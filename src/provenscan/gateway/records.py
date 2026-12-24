"""The gateway's own records: runs, requests sent, approvals, evidence and the log.

They share one database on purpose. A stop and a decision to send can never overlap, because each
is one locked transaction that also writes the log.
"""

import hmac
import json
import sqlite3
import time
from collections.abc import Generator
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from provenscan.gateway.models import Limits
from provenscan.sealed import load_key, seal

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY, consent_id TEXT NOT NULL, state TEXT NOT NULL, started REAL NOT NULL,
    limits TEXT NOT NULL, pins TEXT NOT NULL, calm_since INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sends (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, at REAL NOT NULL,
    endpoint TEXT NOT NULL, delay REAL NOT NULL, seconds REAL, failed INTEGER);
CREATE INDEX IF NOT EXISTS sends_by_run ON sends (run_id, id);
CREATE TABLE IF NOT EXISTS holds (
    id TEXT PRIMARY KEY, run_id TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL,
    since REAL NOT NULL, shown TEXT NOT NULL, position INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log (
    seq INTEGER PRIMARY KEY, entry TEXT NOT NULL, seal TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK (id = 1), seal TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
    BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
    BEGIN SELECT RAISE(ABORT, 'the log is append-only'); END;
"""

RunState = Literal["running", "paused", "stopped"]
HoldState = Literal["pending", "approved", "used", "rejected", "timed out"]


class LogError(Exception):
    """The log was altered, or entries are missing."""


@dataclass(frozen=True)
class Run:
    id: str
    consent_id: str
    state: RunState
    started: float
    limits: Limits
    pins: dict[str, list[str]]
    calm_since: int
    """Only requests after this one count towards signs of distress."""


@dataclass(frozen=True)
class Hold:
    id: str
    run_id: str
    digest: str
    state: HoldState
    since: float
    shown: dict[str, Any]


class Session:
    """One locked transaction."""

    def __init__(self, db: sqlite3.Connection, key: bytes) -> None:
        self._db, self._key = db, key

    # Runs

    def add_run(self, run: Run) -> None:
        self._db.execute(
            "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?)",
            (run.id, run.consent_id, run.state, run.started, run.limits.model_dump_json(),
             json.dumps(run.pins), run.calm_since),
        )  # fmt: skip

    def runs(self, run_id: str | None = None) -> list[Run]:
        where, values = ("WHERE id = ?", (run_id,)) if run_id else ("", ())
        rows = self._db.execute(f"SELECT * FROM runs {where} ORDER BY started", values)
        return [
            Run(row[0], row[1], row[2], row[3], Limits.model_validate_json(row[4]),
                json.loads(row[5]), row[6])
            for row in rows
        ]  # fmt: skip

    def set_state(self, run_id: str, state: RunState) -> None:
        """A run that starts again is judged only on what happens from now on."""
        self._db.execute(
            "UPDATE runs SET state = ?, calm_since = (SELECT coalesce(max(id), 0) FROM sends)"
            " WHERE id = ?",
            (state, run_id),
        )

    # Requests sent

    def add_send(self, run_id: str, at: float, endpoint: str, delay: float) -> int:
        added = self._db.execute(
            "INSERT INTO sends (run_id, at, endpoint, delay) VALUES (?, ?, ?, ?)",
            (run_id, at, endpoint, delay),
        )
        return int(added.lastrowid or 0)

    def finish_send(self, send_id: int, seconds: float, *, failed: bool) -> None:
        self._db.execute(
            "UPDATE sends SET seconds = ?, failed = ? WHERE id = ?", (seconds, failed, send_id)
        )

    def count_sends(self, run_id: str, *, after: float = 0, delays_at: str | None = None) -> int:
        query = "SELECT count(*) FROM sends WHERE run_id = ? AND at > ?"
        values: list[object] = [run_id, after]
        if delays_at is not None:
            query += " AND delay > 0 AND endpoint = ?"
            values.append(delays_at)
        return int(self._db.execute(query, values).fetchone()[0])

    def recent(self, run: Run, count: int) -> list[tuple[float, bool]]:
        """The newest replies as (seconds, failed), newest first."""
        rows = self._db.execute(
            "SELECT seconds, failed FROM sends WHERE run_id = ? AND id > ?"
            " AND seconds IS NOT NULL ORDER BY id DESC LIMIT ?",
            (run.id, run.calm_since, count),
        )
        return [(float(seconds), bool(failed)) for seconds, failed in rows]

    # Approvals

    def add_hold(self, hold: Hold) -> None:
        self._db.execute(
            "INSERT INTO holds VALUES (?, ?, ?, ?, ?, ?,"
            " (SELECT coalesce(max(position), -1) + 1 FROM holds))",
            (hold.id, hold.run_id, hold.digest, hold.state, hold.since, json.dumps(hold.shown)),
        )

    def holds(
        self, *, hold_id: str | None = None, state: HoldState | None = None,
        run_id: str | None = None, digest: str | None = None,
    ) -> list[Hold]:  # fmt: skip
        """Oldest first."""
        wanted = {"id": hold_id, "state": state, "run_id": run_id, "digest": digest}
        chosen = {name: value for name, value in wanted.items() if value is not None}
        where = " AND ".join(["1", *(f"{name} = ?" for name in chosen)])
        rows = self._db.execute(
            f"SELECT * FROM holds WHERE {where} ORDER BY position", tuple(chosen.values())
        )
        return [Hold(*row[:5], shown=json.loads(row[5])) for row in rows]

    def set_hold(self, hold_id: str, state: HoldState, since: float) -> None:
        self._db.execute(
            "UPDATE holds SET state = ?, since = ? WHERE id = ?", (state, since, hold_id)
        )

    # Evidence and the log

    def digest(self, *parts: object) -> str:
        """Keyed, so that a short password can't be guessed from a digest in the log."""
        return seal(self._key, "digest", *parts)

    def add_evidence(self, evidence_id: str, body: dict[str, Any]) -> str:
        text = json.dumps(body)
        self._db.execute("INSERT INTO evidence VALUES (?, ?)", (evidence_id, text))
        return self.digest(text)

    def evidence(self, evidence_id: str) -> dict[str, Any] | None:
        row = self._db.execute("SELECT body FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def forget(self, run_id: str, at: float, reason: str) -> int:
        """Delete the saved replies and held requests of a run. The log says so, and stays whole."""
        names = [e["evidence"] for e in self.entries()
                 if e["event"] == "reply" and e.get("run") == run_id]  # fmt: skip
        gone = sum(
            self._db.execute("DELETE FROM evidence WHERE id = ?", (name,)).rowcount
            for name in names
        )
        for table in ("holds", "sends"):
            gone += self._db.execute(
                f"DELETE FROM {table} WHERE run_id = ?",  # noqa: S608
                (run_id,),
            ).rowcount
        if gone:
            self.log(at, "forget", run=run_id, reason=reason, removed=gone)
        return gone

    def log(self, at: float, event: str, **details: object) -> int:
        """Add an entry. A log that was cut short or altered at the end can't be continued."""
        last = self._db.execute("SELECT seq, seal FROM log ORDER BY seq DESC LIMIT 1").fetchone()
        if last is None and event != "created":
            raise LogError("the log is missing")
        self._check_head(last)
        seq, previous = (last[0] + 1, last[1]) if last else (1, "")
        time = datetime.fromtimestamp(at, UTC).isoformat()
        kept = {name: value for name, value in details.items() if value is not None}
        text = json.dumps({"time": time, "event": event, **kept})
        sealed = seal(self._key, "entry", seq, text, previous)
        self._db.execute("INSERT INTO log VALUES (?, ?, ?)", (seq, text, sealed))
        self._db.execute(
            "INSERT OR REPLACE INTO head VALUES (1, ?)", (seal(self._key, "head", seq, sealed),)
        )
        return seq

    def _check_head(self, last: tuple[int, str] | None) -> None:
        head = self._db.execute("SELECT seal FROM head").fetchone()
        if last is None and head is None:
            return
        if not last or not head or not hmac.compare_digest(head[0], seal(self._key, "head", *last)):
            raise LogError("the newest log entries are missing or altered")

    def verify(self) -> tuple[int, str]:
        """Check every entry and every piece of evidence. Return the count and the last seal."""
        previous, last = "", None
        missing: dict[int, str] = {}
        for expected, (seq, text, sealed) in enumerate(
            self._db.execute("SELECT seq, entry, seal FROM log ORDER BY seq").fetchall(), 1
        ):
            right = seal(self._key, "entry", expected, text, previous)
            if seq != expected or not hmac.compare_digest(sealed, right):
                raise LogError(f"the log was altered at entry {expected}")
            entry = json.loads(text)
            if entry["event"] == "reply" and not self._has(entry):
                missing[expected] = entry.get("run", "")
            if entry["event"] == "forget":  # it covers only what came before it
                missing = {n: run for n, run in missing.items()
                           if run != entry["run"] or self._is_there(n)}  # fmt: skip
            previous, last = sealed, (seq, sealed)
        if last is None:
            raise LogError("the log is missing")
        self._check_head(last)
        if missing:
            raise LogError(f"the evidence for entry {min(missing)} is missing or altered")
        return last

    def _is_there(self, seq: int) -> bool:
        """Deleted evidence is fine after "forget". Evidence that is there but altered isn't."""
        [text] = self._db.execute("SELECT entry FROM log WHERE seq = ?", (seq,)).fetchone()
        return self.evidence(json.loads(text)["evidence"]) is not None

    def _has(self, entry: dict[str, Any]) -> bool:
        found = self._db.execute("SELECT body FROM evidence WHERE id = ?", (entry["evidence"],))
        row = found.fetchone()
        return row is not None and hmac.compare_digest(
            entry["evidence_digest"], self.digest(row[0])
        )

    def entries(self) -> list[dict[str, Any]]:
        rows = self._db.execute("SELECT seq, entry FROM log ORDER BY seq")
        return [{"seq": seq, **json.loads(entry)} for seq, entry in rows]


class Records:
    def __init__(self, path: Path, key_path: Path | None = None) -> None:
        self._path = path
        key_path = key_path or path.with_suffix(".key")
        new = not key_path.exists()
        self._key = load_key(key_path)
        if new:  # from now on, an empty log means that someone removed it
            with self.open() as db:
                db.log(time.time(), "created")

    @contextmanager
    def open(self) -> Generator[Session]:
        with closing(sqlite3.connect(self._path, timeout=5, isolation_level=None)) as db:
            db.executescript(_SCHEMA)
            db.execute("PRAGMA secure_delete = ON")
            db.execute("BEGIN IMMEDIATE")
            try:
                yield Session(db, self._key)
            except BaseException:
                db.execute("ROLLBACK")
                raise
            db.execute("COMMIT")
