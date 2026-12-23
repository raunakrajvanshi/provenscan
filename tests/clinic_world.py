"""A small stand-in for the practice app, in memory, so that access checks can be tested fast.

It's written separately from the practice app. `flaws` switches single loopholes on."""

import asyncio
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from practice_app.app import seed
from practice_app.app.flaws import FlawSet
from practice_app.app.naming import Naming
from practice_app.app.permissions import PRIVATE_FIELDS, scope_for
from practice_app.app.routes.accounts import MENU
from practice_app.builder import variants
from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, RunResult, TesterPack
from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from provenscan.runners.checks_only import ChecksOnlyRunner
from tests import library_world
from tests.consent_samples import OWNER
from tests.gateway_world import Live

ENTRIES = tuple(f"RBAC-0{n}" for n in range(1, 9))
Row = dict[str, Any]


class Refused(Exception):
    def __init__(self, status: int) -> None:
        self.status = status


@dataclass
class Session:
    user: int
    role: str
    """The role at the time of signing in."""


@cache
def pack(number: int = 0) -> TesterPack:
    return TesterPack.model_validate(variants.tester_pack(FlawSet(flaws={}, seed=number)))


class Clinic:
    def __init__(self, *flaws: str, number: int = 0) -> None:
        self.flaws, self.names = set(flaws), Naming(number)
        self.tables: dict[str, dict[int, Row]] = {}
        for name, (columns, rows) in seed.rows(number).items():
            keys = columns.split(", ")
            made: list[Row] = [dict(zip(keys, row, strict=True)) for row in rows]
            self.tables[name] = {row["id"]: row for row in made}
        self.passwords = {a.username: a.password for a in seed.accounts(number)}
        self.sessions: dict[str, Session] = {}
        self.arrived: list[str] = []
        self.waited = 0.0
        """Seconds that the last reply took longer than usual."""
        self.changed_themselves: set[str] = set()
        self.broken: set[str] = set()
        """Requests that fail with status 500, such as `DELETE /prescriptions`."""

    def answer(self, method: str, path: str, token: str, body: Row) -> tuple[int, Any]:
        """Like a web app: find the route, check the user, and reply."""
        self.arrived.append(f"{method} {path}")
        if any(f"{method} {path}".startswith(prefix) for prefix in self.broken):
            return 500, {"detail": "a fault"}
        if path == "/login":
            return 200, {"access_token": self.sign_in(body)}
        if token not in self.sessions:
            return 401, {"detail": "Sign in"}
        session = self.sessions[token]
        me = self.tables["users"][session.user]
        first, _, rest = path.strip("/").partition("/")
        plain = {self.names.path(name).strip("/"): name for name in (
            "appointments", "notes", "patients", "prescriptions", "audit", "exports", "roster",
            "directory", "me", "users", "doctors", "clinics", "availability",
        )}.get(first)  # fmt: skip
        if not plain:
            return 404, {"detail": "Not found"}
        try:
            shown = getattr(self, f"{method.lower()}_{plain}")(me, session, rest, body)
            return (204, "") if shown is None else (200, self.show(shown))
        except (Refused, AttributeError) as no:
            status = no.status if isinstance(no, Refused) else 405
            return status, {"detail": getattr(no, "detail", "No")}

    def sign_in(self, body: Row) -> str:
        assert self.passwords[body["username"]] == body["password"]
        [user] = [u for u in self.tables["users"].values() if u["username"] == body["username"]]
        token = f"opaque-session-{len(self.sessions):06}"
        self.sessions[token] = Session(user["id"], user["role"])
        return token

    def show(self, value: Any) -> Any:  # noqa: ANN401
        if isinstance(value, list):
            return [self.show(item) for item in value]  # pyright: ignore[reportUnknownVariableType]
        if isinstance(value, dict):
            return {self.names.field(k): v for k, v in value.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        return value

    def allow(self, me: Row, resource: str, action: str = "read", row: Row | None = None) -> None:
        scope = scope_for(me["role"], resource, action)
        if scope is None:
            raise Refused(403)
        if row and scope != "any" and row["clinic_id"] != me["clinic_id"]:
            raise Refused(404)
        person = row and row.get("patient_id", row["id"])
        if row and scope == "own" and person != me["patient_id"]:
            raise Refused(404)

    def row(self, table: str, key: str) -> Row:
        if not re.fullmatch(r"\d+", key) or int(key) not in self.tables[table]:
            raise Refused(404)
        return self.tables[table][int(key)]

    def of_clinic(self, table: str, me: Row, *fields: str) -> list[Row]:
        rows = [r for r in self.tables[table].values() if r["clinic_id"] == me["clinic_id"]]
        return [{name: row[name] for name in fields} for row in rows]

    # Reading

    def get_appointments(self, me: Row, _s: Session, key: str, _b: Row) -> Any:  # noqa: ANN401
        fields = ("id", "clinic_id", "patient_id", "title", "reference")
        if not key:
            self.allow(me, "appointments")
            rows = self.of_clinic("appointments", me, *fields)
            mine = me["patient_id"]
            return [row for row in rows if mine is None or row["patient_id"] == mine]
        row = self.row("appointments", key)
        if "RBAC-01" not in self.flaws or row["clinic_id"] != me["clinic_id"]:
            self.allow(me, "appointments", row=row)
        return {name: row[name] for name in fields}

    def get_notes(self, me: Row, _s: Session, key: str, _b: Row) -> Row:
        row = self.row("notes", key)
        self.allow(me, "notes", row=None if "RBAC-06" in self.flaws else row)
        return row

    def get_patients(self, me: Row, _s: Session, key: str, _b: Row) -> Row:
        row = self.row("patients", key)
        self.allow(me, "patients", row=row)
        hidden = [f for f, roles in PRIVATE_FIELDS["patients"].items() if me["role"] not in roles]
        return {k: v for k, v in row.items() if k not in hidden or "RBAC-07" in self.flaws}

    def get_prescriptions(self, me: Row, _s: Session, key: str, _b: Row) -> Row:
        row = self.row("prescriptions", key)
        self.allow(me, "prescriptions", row=row)
        return row

    def _page(self, flaw: str, name: str, table: str, me: Row) -> list[Row]:
        if not (flaw in self.flaws and me["role"] != "patient"):
            self.allow(me, name)
        return self.of_clinic(table, me, "id", "reference")

    def get_audit(self, me: Row, _s: Session, _k: str, _b: Row) -> list[Row]:
        return self._page("RBAC-02", "audit", "audit", me)

    def get_exports(self, me: Row, _s: Session, _k: str, _b: Row) -> list[Row]:
        return self._page("RBAC-04", "exports", "patients", me)

    def get_directory(self, me: Row, _s: Session, _k: str, _b: Row) -> list[Row]:
        return self._page("", "directory", "patients", me)

    def get_roster(self, me: Row, session: Session, _k: str, _b: Row) -> list[Row]:
        role = session.role if "RBAC-08" in self.flaws else me["role"]
        return self._page("", "roster", "users", me | {"role": role})

    def get_me(self, me: Row, _s: Session, page: str, _b: Row) -> Any:  # noqa: ANN401
        if page == "menu":
            return [self.names.path(name) for name in MENU if scope_for(me["role"], name, "read")]
        if page:
            return {"count": 1}
        return {k: me[k] for k in ("id", "name", "role", "clinic_id", "label", "reference")}

    # Changing

    def patch_me(self, me: Row, _s: Session, _k: str, body: Row) -> Row:
        self.changed_themselves.add(me["username"])
        for name in ("name", "label", *(["role"] if "RBAC-03" in self.flaws else [])):
            me[name] = body.get(self.names.field(name), me[name])
        return self.get_me(me, _s, "", body)

    def post_prescriptions(self, me: Row, _s: Session, _k: str, body: Row) -> Row:
        if "POST" not in self.flaws:
            self.allow(me, "prescriptions", "create")
        given = {name: body[self.names.field(name)] for name in ("patient_id", "drug", "dose")}
        key = max(1000, *self.tables["prescriptions"]) + 1
        new = {"id": key, "clinic_id": me["clinic_id"], **given, "reference": f"REF-NEW{key}"}
        self.tables["prescriptions"][key] = new
        return new

    def _may_change(self, me: Row, key: str, action: str) -> Row:
        row = self.row("prescriptions", key)
        self.allow(me, "prescriptions", "read" if "RBAC-05" in self.flaws else action, row)
        return row

    def put_prescriptions(self, me: Row, _s: Session, key: str, body: Row) -> Row:
        row = self._may_change(me, key, "update")
        row["dose"] = body[self.names.field("dose")]
        return row

    def delete_prescriptions(self, me: Row, _s: Session, key: str, _b: Row) -> None:
        del self.tables["prescriptions"][self._may_change(me, key, "delete")["id"]]

    def put_users(self, me: Row, _s: Session, rest: str, body: Row) -> None:
        if "GRANT" not in self.flaws:
            self.allow(me, "users", "update_role")
        [role] = body.values()
        self.row("users", rest.partition("/")[0])["role"] = role


class ClinicWorld:
    """The stand-in clinic behind a real gateway with real consent, tested without an AI."""

    def __init__(
        self, folder: Path, *flaws: str, number: int = 0, clinic: Clinic | None = None,
        entries: tuple[str, ...] = ENTRIES, key_host: str = "",
    ) -> None:  # fmt: skip
        self.folder, self.clinic = folder, clinic or Clinic(*flaws, number=number)
        self.entries = entries
        self.pack, self.approving = pack(number), True
        self.waits: list[float] = []
        people = {a.alias: (a.username, a.password) for a in seed.accounts(number)}
        self.live = Live(folder, 8080, sender=self._send, people=people, key_host=key_host)
        self.library = library_world.World(folder, entries).library

    def _send(
        self, address: Address, _ip: str, method: str, headers: Mapping[str, str],
        body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        self.before(address.sent)
        token = {k.lower(): v for k, v in headers.items()}.get("authorization", "")
        status, shown = self.clinic.answer(
            method, address.path, token.removeprefix("Bearer "), json.loads(body or b"{}")
        )
        return Reply(status, 0.01 + self.clinic.waited, {}, json.dumps(shown).encode())

    def before(self, sent: str) -> None:
        """Called with the whole address of each request, before it's answered."""

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        self.live.wait(1)
        result = self.live.gateway.handle(request)
        if result.hold_id and self.approving:
            self.live.control.decide(result.hold_id, OWNER, approve=True)
        return result

    def job(self, *entries: str, **more: Any) -> RunJob:  # noqa: ANN401
        details: dict[str, Any] = {
            "run_id": self.live.run, "app": "clinic", "base_url": "http://app:8080",
            "pack": self.pack, "entries": entries or self.entries, "ask": self.ask,
        }  # fmt: skip
        return RunJob(**(details | more))

    def go(self, *entries: str, **more: Any) -> RunResult:  # noqa: ANN401

        async def pause(seconds: float) -> None:
            self.waits.append(seconds)
            self.live.wait(seconds)

        runner = ChecksOnlyRunner(
            self.library, self.folder / "data", pause=pause,
            clock=lambda: self.live.now.timestamp(),
        )  # fmt: skip
        return asyncio.run(runner.run(self.job(*entries, **more)))

    def ledger(self) -> Ledger:
        return Ledger(self.folder / "data/runs.db")

    def found(self, result: RunResult) -> set[tuple[str, str]]:
        return {(f.entry_id, f.endpoint) for f in result.findings if f.proven}

    def verdicts(self, entry: str) -> dict[str, str]:
        checks = self.ledger().checks(self.live.run)
        return {c["what"]: c["verdict"] for c in checks if c["entry_id"] == entry}
