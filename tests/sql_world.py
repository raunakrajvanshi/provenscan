"""The stand-in clinic with a real SQL engine behind some pages, so that injection really happens.

SQLite can't pause, so this reads the pause command and adds the time to the reply."""

import random
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from tests.clinic_world import Clinic, ClinicWorld, Refused, Row, Session

SQL_ENTRIES = tuple(f"SQLI-0{n}" for n in range(1, 8))
_PAUSE = re.compile(r"\(SELECT 1 FROM pg_sleep\(([\d.]+)\)\) = 1")
_TEXT = re.compile(r"'(?:[^']|'')*'")


def _plain(value: object) -> object:
    return value.isoformat() if isinstance(value, datetime) else value


class SqlClinic(Clinic):
    def __init__(
        self, *flaws: str, number: int = 0, noisy: bool = False, slow: float = 0, seed: int = 1
    ) -> None:
        super().__init__(*flaws, number=number)
        self.noisy, self.slow, self.random = noisy, slow, random.Random(seed)
        self.commands: list[str] = []
        """Every command that was built from text."""
        self.values: list[tuple[str, str]] = []
        """Every decoded query value that arrived, with its page."""

    def answer(self, method: str, path: str, token: str, body: Row) -> tuple[int, Any]:
        self.waited = self.slow * (0.8 + 0.4 * self.random.random())
        if path in ("/auth/login", "/auth/staff-login"):
            self.arrived.append(f"{method} {path}")
            return self._log_in(path, body)
        if path == "/auth/logout":
            self.arrived.append(f"{method} {path}")
            return (204, "") if self.sessions.pop(token, None) else (401, {"detail": "Sign in"})
        status, shown = super().answer(method, path, token, body)
        if self.noisy and path != "/login" and shown != "":
            extra = {"request_id": self.random.randbytes(6).hex(), "ms": self.random.random()}
            shown = {"data": shown, **extra}
        return status, shown

    def _log_in(self, path: str, body: Row) -> tuple[int, Any]:
        name, password = body["username"], body["password"]
        staff = path.endswith("staff-login")
        users = [{**u, "password": self.passwords[u["username"]]}
                 for u in self.tables["users"].values()]  # fmt: skip
        if staff and "SQLI-05" in self.flaws:
            where = f"username = '{name}' AND password = '{password}' AND role <> 'patient'"
            found = self.run(f"SELECT id FROM people WHERE {where}", people=users)
        else:
            found = [u for u in users if (u["username"], u["password"]) == (name, password)
                     and not (staff and u["role"] == "patient")]  # fmt: skip
        if not found:
            return 401, {"detail": "Wrong username or password"}
        user = self.tables["users"][int(found[0]["id"])]
        token = f"opaque-session-{len(self.sessions):06}-{self.random.randbytes(4).hex()}"
        self.sessions[token] = Session(user["id"], user["role"])
        return 200, {"access_token": token, "token_type": "bearer"}

    def run(self, command: str, **extra: list[Row]) -> list[Row]:
        self.commands.append(command)
        for seconds in _PAUSE.findall(_TEXT.sub("''", command)):  # not inside a quoted text
            self.waited += float(seconds)
        if _PAUSE.search(_TEXT.sub("''", command)):
            command = _PAUSE.sub("1=1", command)
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        for name, rows in ({n: list(t.values()) for n, t in self.tables.items()} | extra).items():
            if rows and name in command:
                columns = ", ".join(rows[0])
                db.execute(f"CREATE TABLE {name} ({columns})")
                marks = ", ".join("?" * len(rows[0]))
                db.executemany(f"INSERT INTO {name} VALUES ({marks})",
                               [tuple(map(_plain, row.values())) for row in rows])  # fmt: skip
        try:
            return [dict(row) for row in db.execute(command)]
        finally:
            db.close()

    def value(self, page: str, path: str, name: str, default: str = "") -> str:
        """The value of a query field, which the base class cut off with the path."""
        found = dict(self.query).get(self.names.field(name), dict(self.query).get(name, default))
        self.values.append((page, found))
        return found

    query: list[tuple[str, str]] = []

    # Pages

    def get_doctors(self, _me: Row, _s: Session, _k: str, _b: Row) -> Any:  # noqa: ANN401
        code = self.value("doctors", "", "clinic")
        start = ("SELECT u.id, u.name, u.reference FROM users u JOIN clinics c ON"
                 " c.id = u.clinic_id WHERE u.role = 'doctor' AND c.code = ")  # fmt: skip
        if "SQLI-01" not in self.flaws:
            return self.run(start + self.quoted(code))
        try:
            return self.run(f"{start}'{code}'")
        except sqlite3.Error as error:
            raise Broken(500, f"Database error: sqlite3.OperationalError: {error}") from error

    @staticmethod
    def quoted(text: str) -> str:
        return "'" + text.replace("'", "''") + "'"

    def get_clinics(self, _me: Row, _s: Session, page: str, _b: Row) -> Any:  # noqa: ANN401
        if page != "exists":
            raise Refused(404)
        code = self.value("clinics", "", "code")
        text = f"'{code}'" if "SQLI-02" in self.flaws else self.quoted(code)
        try:
            return {"exists": bool(self.run(f"SELECT id FROM clinics WHERE code = {text}"))}
        except sqlite3.Error:
            return {"exists": False}

    def get_availability(self, _me: Row, _s: Session, _k: str, _b: Row) -> Any:  # noqa: ANN401
        code = self.value("availability", "", "clinic")
        try:
            if "SQLI-03" in self.flaws:
                self.run(f"SELECT count(*) AS n FROM clinics WHERE code = '{code}'")
        except sqlite3.Error:
            pass
        return {"status": "received"}

    def get_directory(self, me: Row, _s: Session, _k: str, _b: Row) -> Any:  # noqa: ANN401
        self.allow(me, "directory")
        name = self.value("directory", "", "q")
        text = f"'%{name}%'" if "SQLI-04" in self.flaws else self.quoted(f"%{name}%")
        start = f"SELECT id, name, reference FROM patients WHERE clinic_id = {me['clinic_id']}"
        try:
            return self.run(f"{start} AND name LIKE {text}")
        except sqlite3.Error as error:
            raise Refused(400) from error

    def get_appointments(self, me: Row, s: Session, key: str, body: Row) -> Any:  # noqa: ANN401
        if key:
            if not key.isdigit():
                raise Refused(422)
            return super().get_appointments(me, s, key, body)
        self.allow(me, "appointments")
        sort = self.value("appointments", "", "sort", "id")
        columns = {self.names.field(c): c for c in ("id", "title", "starts_at")}
        if sort not in columns and "SQLI-06" not in self.flaws:
            raise Refused(422)
        where = f"clinic_id = {me['clinic_id']}"
        if me["patient_id"] is not None:
            where += f" AND patient_id = {me['patient_id']}"
        try:
            order = columns.get(sort, sort)
            return self.run(f"SELECT * FROM appointments WHERE {where} ORDER BY {order}")
        except sqlite3.Error as error:
            raise Refused(400) from error

    def get_me(self, me: Row, s: Session, page: str, body: Row) -> Any:  # noqa: ANN401
        if page != "colleagues":
            return super().get_me(me, s, page, body)
        text = f"'{me['label']}'" if "SQLI-07" in self.flaws else self.quoted(me["label"])
        try:
            where = f"label <> '' AND label = {text}"
            [row] = self.run(f"SELECT count(*) AS n FROM users WHERE {where}")
        except sqlite3.Error:
            return {"count": 0}
        return {"count": row["n"]}


class Broken(Refused):
    """A page that shows the database's own error."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(status)
        self.detail = detail


class SqlWorld(ClinicWorld):
    clinic: SqlClinic

    def __init__(
        self, folder: Path, *flaws: str, number: int = 0, entries: tuple[str, ...] = SQL_ENTRIES,
        **more: Any,  # noqa: ANN401
    ) -> None:  # fmt: skip
        clinic = SqlClinic(*flaws, number=number, **more)
        super().__init__(folder, number=number, clinic=clinic, entries=entries)

    def before(self, sent: str) -> None:
        tail = sent.partition("?")[2]
        self.clinic.query = [
            (unquote_plus(name), unquote_plus(value))
            for name, _, value in (part.partition("=") for part in tail.split("&") if part)
        ]
