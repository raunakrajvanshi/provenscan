"""An append-only history that shows any later alteration.

The history is the only copy of a permission: its current state is simply its newest entry. Each
entry is sealed with a secret key and linked to the one before, so changing, adding or removing an
entry without the key is detected.
"""

import hmac
import json
import sqlite3
from collections.abc import Generator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from provenscan.consent.models import ConsentError
from provenscan.sealed import SealError, load_key, seal

_SCHEMA = """
CREATE TABLE IF NOT EXISTS history (
    seq INTEGER PRIMARY KEY, record_id TEXT NOT NULL, at TEXT NOT NULL, by TEXT NOT NULL,
    action TEXT NOT NULL, reason TEXT NOT NULL, body TEXT NOT NULL, seal TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS head (
    id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL, seal TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS history_no_update BEFORE UPDATE ON history
    BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS history_no_delete BEFORE DELETE ON history
    BEGIN SELECT RAISE(ABORT, 'history is append-only'); END;
"""


class TamperedError(ConsentError):
    """The stored history doesn't match its seals."""


@dataclass(frozen=True)
class Entry:
    seq: int
    record_id: str
    at: str
    by: str
    action: str
    reason: str
    body: dict[str, Any]


class History:
    """One locked look at the history. It's checked from the start before anything is trusted."""

    def __init__(self, db: sqlite3.Connection, key: bytes, about: str = "consent") -> None:
        self._db, self._key, self._about = db, key, about
        self._entries, self._last_seal = self._verified()

    def _seal(self, *parts: object) -> str:
        return seal(self._key, *parts)

    def _verified(self) -> tuple[list[Entry], str]:
        entries: list[Entry] = []
        seal = ""
        for *fields, body, stored in self._db.execute("SELECT * FROM history ORDER BY seq"):
            seal = self._seal("entry", *fields, body, seal)
            if fields[0] != len(entries) + 1 or not hmac.compare_digest(seal, stored):
                raise TamperedError(
                    f"{self._about} history was altered at entry {len(entries) + 1}"
                )
            entries.append(Entry(*fields, body=json.loads(body)))
        head = self._db.execute("SELECT seq, seal FROM head").fetchone()
        expected = (len(entries), self._seal("head", len(entries), seal)) if entries else None
        if head != expected:
            raise TamperedError(f"{self._about} history is missing entries")
        return entries, seal

    def entries(self, record_id: str) -> list[Entry]:
        return [entry for entry in self._entries if entry.record_id == record_id]

    def latest(self, record_id: str) -> Entry | None:
        return next((e for e in reversed(self._entries) if e.record_id == record_id), None)

    def newest(self) -> dict[str, Entry]:
        """The current state of every record, oldest record first."""
        found: dict[str, Entry] = {}
        for entry in self._entries:
            found[entry.record_id] = entry
        return found

    def append(
        self, record_id: str, at: datetime, by: str, action: str, reason: str, body: dict[str, Any]
    ) -> None:
        seq, text = len(self._entries) + 1, json.dumps(body, sort_keys=True)
        fields = (seq, record_id, at.isoformat(), by, action, reason)
        self._last_seal = self._seal("entry", *fields, text, self._last_seal)
        self._db.execute(
            "INSERT INTO history VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (*fields, text, self._last_seal)
        )
        self._db.execute(
            "INSERT OR REPLACE INTO head VALUES (1, ?, ?)",
            (seq, self._seal("head", seq, self._last_seal)),
        )
        self._entries.append(Entry(*fields, body=json.loads(text)))


class Store:
    """One file of sealed history. `about` says in messages what it holds."""

    def __init__(self, path: Path, key_path: Path | None = None, about: str = "consent") -> None:
        self._path, self._about = path, about
        try:
            self._key = load_key(key_path or path.with_suffix(".key"))
        except SealError as error:
            raise ConsentError(str(error)) from error

    @contextmanager
    def open(self) -> Generator[History]:
        """Lock the history, check it, and save the changes only if nothing goes wrong."""
        with closing(sqlite3.connect(self._path, timeout=5, isolation_level=None)) as db:
            db.executescript(_SCHEMA)
            db.execute("BEGIN IMMEDIATE")
            try:
                yield History(db, self._key, self._about)
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
