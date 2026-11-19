import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import pytest

from provenscan.consent.store import Store, TamperedError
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
