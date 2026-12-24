import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from provenscan.consent.store import DELETED, Entry, Store, TamperedError
from tests.consent_samples import START


@pytest.fixture
def path(tmp_path: Path) -> Path:
    file = tmp_path / "consent.db"
    with Store(file).open() as history:
        for number in range(3):
            history.append("C-1", START, "Olive", f"step {number}", "why", {"state": number})
        history.append("C-2", START, "Sam", "create", "why", {"state": "draft"})
    return file


def tamper(path: Path, *statements: str) -> None:
    """Act as someone with full access to the database file, but without the key."""
    with closing(sqlite3.connect(path)) as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("DROP TRIGGER history_no_delete")
        for statement in statements:
            db.execute(statement)
        db.commit()


def test_history_keeps_person_time_and_reason_in_order(path: Path) -> None:
    with Store(path).open() as history:
        entries = history.entries("C-1")
        latest = history.latest("C-1")
    assert [e.action for e in entries] == ["step 0", "step 1", "step 2"]
    assert {(e.by, e.at, e.reason) for e in entries} == {("Olive", START.isoformat(), "why")}
    assert latest == entries[-1]


@pytest.mark.parametrize("statement", ["UPDATE history SET by = 'x'", "DELETE FROM history"])
def test_the_database_refuses_changes_to_history(path: Path, statement: str) -> None:
    with closing(sqlite3.connect(path)) as db, pytest.raises(sqlite3.Error, match="append-only"):
        db.execute(statement)


@pytest.mark.parametrize(
    "statements",
    [
        ("UPDATE history SET body = '{\"state\": 9}' WHERE seq = 2",),
        ("UPDATE history SET by = 'Mallory' WHERE seq = 4",),
        ("DELETE FROM history WHERE seq = 2",),
        ("DELETE FROM history WHERE seq = 4",),
        ("DELETE FROM history WHERE seq = 4", "UPDATE head SET seq = 3"),
        ("DELETE FROM head",),
        ("INSERT INTO history SELECT 5, record_id, at, by, action, reason, body, seal"
         " FROM history WHERE seq = 1",),
    ],
)  # fmt: skip
def test_alterations_are_detected(path: Path, statements: tuple[str, ...]) -> None:
    tamper(path, *statements)
    with pytest.raises(TamperedError), Store(path).open():
        pass


def test_the_wrong_key_is_detected(path: Path, tmp_path: Path) -> None:
    with pytest.raises(TamperedError), Store(path, tmp_path / "other.key").open():
        pass


def test_a_failed_change_saves_nothing(path: Path) -> None:
    with pytest.raises(RuntimeError), Store(path).open() as history:
        history.append("C-1", START, "Olive", "half done", "why", {})
        raise RuntimeError
    with Store(path).open() as history:
        assert len(history.entries("C-1")) == 3


def test_only_this_user_can_read_the_key(path: Path) -> None:
    assert stat.S_IMODE(path.with_suffix(".key").stat().st_mode) == 0o600


# Deleting details whose agreed time is over


def _without_the_middle(entry: Entry) -> dict[str, Any] | None:
    if entry.record_id == "C-2":
        return None
    return {"state": "short"} if entry.action == "step 1" else entry.body


def test_a_rewritten_history_is_whole_and_says_what_was_removed(path: Path) -> None:
    with Store(path).open() as history:
        before = history.entries("C-1")
        assert history.rewrite(_without_the_middle, START, "code", "time is over") == 2
    with Store(path).open() as history:
        after = history.entries("C-1")
        assert (after[0], after[2]) == (before[0], before[2])
        assert after[1].body == {"state": "short"} and after[1].action == "step 1"
        assert history.latest("C-2") is None
        assert list(history.newest()) == ["C-1"]  # what was deleted isn't a record like the others
        [note] = history.entries(DELETED)
        assert (note.by, note.reason, note.body) == ("code", "time is over", {"entries": 2})
        history.append("C-3", START, "Olive", "create", "why", {})
        assert history.rewrite(_without_the_middle, START, "code", "again") == 0
        assert len(history.entries(DELETED)) == 1


def test_deleted_details_are_gone_from_the_file(tmp_path: Path) -> None:
    file = tmp_path / "findings.db"
    with Store(file).open() as history:
        history.append("E-1", START, "code", "keep", "why", {"reply": "a-very-private-reply" * 50})
        history.append("E-2", START, "code", "keep", "why", {})
    assert b"a-very-private-reply" in file.read_bytes()
    with Store(file).open() as history:
        history.rewrite(lambda one: None if one.record_id == "E-1" else one.body, START, "x", "y")
    left = [one for one in tmp_path.iterdir() if b"a-very-private-reply" in one.read_bytes()]
    assert not left


@pytest.mark.parametrize("statement", ["UPDATE history SET by = 'x'", "DELETE FROM history"])
def test_a_rewritten_history_is_protected_again(path: Path, statement: str) -> None:
    with Store(path).open() as history:
        history.rewrite(_without_the_middle, START, "code", "time is over")
    with closing(sqlite3.connect(path)) as db, pytest.raises(sqlite3.Error, match="append-only"):
        db.execute(statement)
    tamper(path, "DELETE FROM history WHERE record_id = '(deleted)'")
    with pytest.raises(TamperedError), Store(path).open():
        pass


def test_a_rewrite_that_fails_changes_nothing(path: Path) -> None:
    with pytest.raises(RuntimeError), Store(path).open() as history:
        history.rewrite(_without_the_middle, START, "code", "time is over")
        raise RuntimeError
    with Store(path).open() as history:
        assert history.latest("C-2") and not history.entries(DELETED)
    with closing(sqlite3.connect(path)) as db, pytest.raises(sqlite3.Error, match="append-only"):
        db.execute("DELETE FROM history")
