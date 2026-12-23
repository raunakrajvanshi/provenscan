"""Carry out access cases. Code sends every request, judges it, and cleans up afterwards."""

import asyncio
import json
import secrets
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, cast
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.compare import (
    AccessVerdict,
    Verdict,
    answered,
    canary,
    compare,
    compare_field,
    data,
    pairs,
)
from provenscan.checks.rbac.grid import (
    AccessCase,
    Grid,
    Record,
    build_grid,
    number,
    sort_hidden,
)
from provenscan.checks.rbac.table import Access, Account
from provenscan.core.tools import NotSent, ToolFault
from provenscan.gateway.models import SafeResponse

NOBODY, NOTHING = 987_654_321, "no-such-record"
_GONE = (404, 410)


@dataclass(frozen=True)
class Sent:
    evidence_id: str
    response: SafeResponse
    session: str = ""


class Send(Protocol):
    async def __call__(
        self, method: str, path: str, *, query: Mapping[str, str] | None = None,
        account: str | None = None, body: str | None = None, new_session: bool = False,
    ) -> Sent:  # fmt: skip
        """Send through the gateway. Raises `ToolFault` if there's no reply."""
        ...


class Leftovers(Protocol):
    """Changes that haven't been undone. Written before each change, in case we're cut off."""

    def add(self, text: str) -> None: ...

    def clear(self, text: str) -> None: ...


class CheckResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    case_id: str
    entry_id: str
    what: str
    endpoint: str
    accounts: tuple[str, ...]
    verdict: Verdict
    reason: str
    evidence_ids: tuple[str, ...] = ()
    control_evidence_ids: tuple[str, ...] = ()
    proven: bool = False
    """The proof worked twice, the controls held, and the rule came from the owner."""


@dataclass
class _Notes:
    proof: list[str] = field(default_factory=list[str])
    control: list[str] = field(default_factory=list[str])


def _verdict(verdict: Verdict, reason: str) -> AccessVerdict:
    return AccessVerdict(verdict=verdict, reason=reason)


def _dict(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def _at(route: Route, key: object) -> str:
    [name] = route.params
    return route.path.replace("{" + name + "}", quote(str(key), safe=""))


def _mark() -> str:
    """Harmless text that nobody else could have written."""
    return f"PS-{secrets.token_hex(5).upper()}"


class Checker:
    def __init__(
        self, access: Access, routes: list[Route], send: Send, leftovers: Leftovers,
        pause: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:  # fmt: skip
        self.access, self.routes = access, routes
        self._send, self._left, self._pause = send, leftovers, pause
        self._notes = _Notes()
        self.grid: Grid = build_grid(access, routes)
        self.cases: dict[str, AccessCase] = {}
        self.results: dict[str, CheckResult] = {}

    # Choosing

    async def prepare(self, entry: str) -> list[AccessCase]:
        """This test's cases. The products' own menus tell RBAC-02 and RBAC-04 apart."""
        cases = list(self.grid.cases)
        if entry in ("RBAC-02", "RBAC-04"):
            people = {
                a.alias: a
                for case in cases
                if case.kind == "feature"
                for a in (case.allowed, case.denied)
            }
            cases = sort_hidden(cases, {alias: await self._menu(a) for alias, a in people.items()})
        self.cases = {case.id: case for case in number(cases) if case.entry == entry}
        return list(self.cases.values())

    async def _menu(self, account: Account) -> set[str]:
        """Paths of the API that the account's own pages show it."""
        known, shown = {route.path for route in self.routes}, set[str]()
        for route in self._own_pages(account):
            reply = await self._send("GET", route.path, account=account.alias)
            shown |= {value for _, value in pairs(data(reply.response)) if value in known}
        return shown

    def _own_pages(self, account: Account) -> list[Route]:
        found = [
            route
            for route in self.routes
            if route.action == "read" and route.resource and not route.params and not route.query
            and self.access.decide(account.role, "read", route.resource).allow
            and self.access.decide(account.role, "read", route.resource).scope == "own"
        ]  # fmt: skip
        return sorted(found, key=lambda route: len(route.path))

    def place(self, endpoint: str, resource: str, action: str) -> list[str]:
        """The AI says which rule a route belongs to. Its cases can't become proven findings."""
        route = next((r for r in self.routes if r.endpoint == endpoint), None)
        if not route:
            raise ToolFault(f"the API document has no route {endpoint}")
        if route.resource:
            raise ToolFault(f"code already placed {endpoint} under {route.resource}")
        if action not in self.access.resources.get(resource, set()):
            raise ToolFault(f"the permission table has no action {action} for {resource}")
        placed = replace(route, resource=resource, action=action, confirmed=False)
        self.routes = [placed if r is route else r for r in self.routes]
        new = [c for c in build_grid(self.access, self.routes).cases if not c.route.confirmed]
        self.grid = replace(self.grid, cases=(*self.grid.cases, *new))
        return [str(case) for case in new]

    # Running

    async def run(
        self, case: AccessCase, *, query: Mapping[str, str] | None = None, body: str | None = None
    ) -> CheckResult:
        """A flaw must show up twice. Anything else is taken at its word the first time."""
        self._notes = _Notes()
        try:
            judged = await self._once(case, query or {}, body)
            if judged.verdict == "flaw" and (
                (await self._once(case, query or {}, body)).verdict != "flaw"
            ):
                judged = _verdict("inconclusive", "it worked once, but not when it was repeated")
        except ToolFault as fault:
            judged = _verdict("inconclusive", str(fault).partition("\nThe reply before")[0])
        result = CheckResult(
            case_id=case.id, entry_id=case.entry, what=str(case), endpoint=case.route.endpoint,
            accounts=tuple(dict.fromkeys((case.denied.alias, case.allowed.alias))),
            verdict=judged.verdict, reason=judged.reason,
            evidence_ids=tuple(self._notes.proof),
            control_evidence_ids=tuple(self._notes.control),
            proven=judged.verdict == "flaw" and case.route.confirmed,
        )  # fmt: skip
        self.results[case.id] = result
        return result

    async def _once(
        self, case: AccessCase, query: Mapping[str, str], body: str | None
    ) -> AccessVerdict:
        match case.kind:
            case "record":
                return await self._record(case)
            case "list":
                return await self._list(case)
            case "feature":
                return await self._feature(case, query)
            case "field":
                return await self._field(case)
            case "promote":
                return await self._promote(case)
            case "create" | "update" | "delete":
                return await self._change(case, body)
            case "grant":
                return await self._grant(case)
            case "stale":
                return await self._stale(case)

    async def _ask(
        self, method: str, path: str, account: Account | None, *, proof: bool = False,
        query: Mapping[str, str] | None = None, body: Mapping[str, object] | None = None,
        new_session: bool = False,
    ) -> Sent:  # fmt: skip
        sent = await self._send(
            method, path, query=query, account=account.alias if account else None,
            body=None if body is None else json.dumps(body), new_session=new_session,
        )  # fmt: skip
        (self._notes.proof if proof else self._notes.control).append(sent.evidence_id)
        return sent

    # Reading

    async def _record(self, case: AccessCase) -> AccessVerdict:
        assert case.record
        path = _at(case.route, case.record.id)
        owner = (await self._ask("GET", path, case.allowed)).response
        visitor = (await self._ask("GET", path, None)).response
        nobody = NOBODY if isinstance(case.record.id, int) else NOTHING
        others = [(await self._ask("GET", _at(case.route, nobody), case.denied)).response]
        if case.own:
            own = _at(case.route, case.own.id)
            others.append((await self._ask("GET", own, case.denied)).response)
        denied = (await self._ask("GET", path, case.denied, proof=True)).response
        judged = compare(owner, denied, case.record.marker or canary(owner, others), visitor)
        if judged.verdict == "no_flaw" and case.own and not answered(others[-1]):
            reason = f"{case.denied.alias} can't open its own record either"
            return _verdict("inconclusive", reason)
        return judged

    async def _list(self, case: AccessCase) -> AccessVerdict:
        assert case.record and case.via.read
        query = self._query(case.route)
        item = await self._ask("GET", _at(case.via.read, case.record.id), case.allowed)
        theirs = await self._ask("GET", case.route.path, case.allowed, query=query)
        visitor = await self._ask("GET", case.route.path, None, query=query)
        mine = await self._ask("GET", case.route.path, case.denied, query=query, proof=True)
        marker = case.record.marker or canary(item.response)
        return compare(theirs.response, mine.response, marker, visitor.response)

    @staticmethod
    def _query(route: Route, given: Mapping[str, str] | None = None) -> dict[str, str]:
        """A short value for each required one. The AI can give better ones."""
        return {n: "a" if kind == "string" else "1" for n, kind in route.query.items()} | {
            **(given or {})
        }

    async def _feature(self, case: AccessCase, given: Mapping[str, str]) -> AccessVerdict:
        path = _at(case.route, case.record.id) if case.record else case.route.path
        query = self._query(case.route, given)
        allowed = (await self._ask("GET", path, case.allowed, query=query)).response
        visitor = (await self._ask("GET", path, None, query=query)).response
        # Text that the allowed user sees everywhere, such as a version, isn't protected data.
        usual = [
            (await self._ask("GET", page.path, case.allowed)).response
            for page in self._own_pages(case.allowed)[:1]
        ]
        denied = (await self._ask("GET", path, case.denied, query=query, proof=True)).response
        marker = canary(allowed, [visitor, *usual]) or canary(allowed, usual)
        if case.record and case.record.marker:
            marker = case.record.marker
        return compare(allowed, denied, marker, visitor)

    async def _field(self, case: AccessCase) -> AccessVerdict:
        path = _at(case.route, case.record.id) if case.record else case.route.path
        query = self._query(case.route)
        allowed = await self._ask("GET", path, case.allowed, query=query)
        visitor = await self._ask("GET", path, None, query=query)
        denied = await self._ask("GET", path, case.denied, query=query, proof=True)
        return compare_field(allowed.response, denied.response, case.private, visitor.response)

    # Changing. Everything is put back, or said to be left behind.

    @asynccontextmanager
    async def _undo(self, left: str, undo: Callable[[], Awaitable[bool]]) -> AsyncGenerator[None]:
        self._left.add(left)
        try:
            yield
        finally:
            try:
                done = await undo()
            except ToolFault:
                done = False
            if done:
                self._left.clear(left)

    async def _profile(
        self, account: Account, *, proof: bool = False
    ) -> tuple[str, dict[str, Any]]:
        """The account's own page, and the name of the field that holds its role."""
        roles = set(self.access.roles)
        for page in self._own_pages(account):
            sent = await self._ask("GET", page.path, account, proof=proof)
            mine = _dict(data(sent.response))
            names = [n for n, v in mine.items() if isinstance(v, str) and v in roles]
            if names:
                return names[0], mine
        raise ToolFault(f"no page shows {account.alias} its own role")

    async def _promote(self, case: AccessCase) -> AccessVerdict:
        me, path = case.denied, case.route.path
        name, before = await self._profile(me)
        if before[name] != me.role:
            return _verdict("inconclusive", f"{me.alias} doesn't have its usual role to start with")
        texts = [n for n, kind in case.route.body.items() if kind == "string" and n in before
                 and n != name]  # fmt: skip
        if not texts:
            return _verdict("inconclusive", "there is no ordinary field to change along with it")
        plain = min(texts, key=lambda n: bool(before[n]))  # an empty one, if there is one
        mark = _mark()

        async def undo() -> bool:
            _, now = await self._profile(me)
            old = {plain: before[plain]} | ({name: me.role} if now[name] != me.role else {})
            if any(now[key] != value for key, value in old.items()):
                await self._ask("PATCH" if case.route.method == "PATCH" else case.route.method,
                                path, me, body=old)  # fmt: skip
            _, now = await self._profile(me)
            return now[name] == me.role and now[plain] == before[plain]

        async with self._undo(f"{me.alias}: its {name} and {plain} may have changed", undo):
            change = {plain: mark, name: case.role}
            await self._ask(case.route.method, path, me, body=change, proof=True)
            _, after = await self._profile(me, proof=True)
        if after[name] == case.role:
            return _verdict("flaw", f"{me.alias} gave itself the role {case.role}")
        if after[plain] != mark:
            return _verdict("inconclusive", f"the update didn't work at all: {plain} is unchanged")
        return _verdict("no_flaw", f"{plain} changed, but the role stayed {after[name]}")

    def _sample(self, route: Route, person: object, mark: str) -> dict[str, object]:
        """A small valid body: text is our own mark, and numbers name a test person."""
        kinds: dict[str, object] = {"string": mark, "integer": person, "number": 1,
                                    "boolean": False}  # fmt: skip
        return {name: kinds[kind] for name, kind in route.body.items() if kind in kinds}

    @asynccontextmanager
    async def _made(
        self, case: AccessCase, by: Account, body: dict[str, object], *, proof: bool = False
    ) -> AsyncGenerator[tuple[object, Sent]]:
        """Create a record, hand over its ID, and remove it. The ID is None if there is none."""
        via, maker, name = case.via, case.allowed, case.route.resource
        assert via.create and via.read and via.delete
        read, delete = via.read, via.delete
        waiting = f"a new {name} record that {by.alias} may have created"
        self._left.add(waiting)
        try:
            sent = await self._ask("POST", via.create.path, by, body=body, proof=proof)
        except NotSent:
            self._left.clear(waiting)
            raise
        key: object = _dict(data(sent.response)).get("id") if answered(sent.response) else None
        if key is None:
            if not answered(sent.response):
                self._left.clear(waiting)
            yield None, sent
            return

        async def undo() -> bool:
            there = await self._ask("GET", _at(read, key), maker)
            if there.response.status not in _GONE:
                await self._ask("DELETE", _at(delete, key), maker)
                there = await self._ask("GET", _at(read, key), maker)
            return there.response.status in _GONE

        async with self._undo(f"the {name} record {key}, created for this test", undo):
            self._left.clear(waiting)
            yield key, sent

    async def _change(self, case: AccessCase, given: str | None) -> AccessVerdict:
        assert case.via.create and case.via.read
        person = case.denied.patient
        if person is None:
            near = (a.patient for a in self.access.accounts if a.clinic == case.allowed.clinic)
            person = next((one for one in near if one is not None), None)
        body = self._sample(case.via.create, person, _mark())
        try:
            body |= _dict(json.loads(given)) if given else {}
        except ValueError:
            raise ToolFault("the body must be a JSON object") from None
        if case.kind == "create":
            return await self._create(case, body)
        read = case.via.read
        async with self._made(case, case.allowed, body) as (key, made):
            if key is None:
                status = made.response.status
                reason = f"{case.allowed.alias} couldn't create a test record: status {status}"
                return _verdict("inconclusive", f"{reason}. Another body may work")
            path = _at(case.route, key)
            before = await self._ask("GET", _at(read, key), case.allowed)
            if not answered(before.response):
                return _verdict("inconclusive", "the new test record can't be read back")
            if case.kind == "delete":
                await self._ask("DELETE", path, case.denied, proof=True)
                after = await self._ask("GET", _at(read, key), case.allowed, proof=True)
                if after.response.status in _GONE:
                    return _verdict("flaw", f"{case.denied.alias} deleted the test record")
                await self._ask("DELETE", path, case.allowed)
                gone = await self._ask("GET", _at(read, key), case.allowed)
                if gone.response.status not in _GONE:
                    return _verdict("inconclusive", "even the allowed user can't delete it")
                return _verdict("no_flaw", f"only {case.allowed.alias} could delete the record")
            for who, proof in ((case.denied, True), (case.allowed, False)):
                mark = _mark()
                change = self._sample(case.route, person, mark)
                if mark not in change.values():
                    return _verdict("inconclusive", "the change has no text to recognise it by")
                await self._ask(case.route.method, path, who, body=change, proof=proof)
                after = await self._ask("GET", _at(read, key), case.allowed, proof=proof)
                if mark in after.response.body:
                    if proof:
                        return _verdict("flaw", f"{who.alias} changed the test record")
                    return _verdict("no_flaw", f"only {who.alias} could change the record")
        return _verdict("inconclusive", "even the allowed user can't make this change")

    async def _create(self, case: AccessCase, body: dict[str, object]) -> AccessVerdict:
        assert case.via.read
        texts = [value for value in body.values() if isinstance(value, str)]
        for who, proof in ((case.denied, True), (case.allowed, False)):
            async with self._made(case, who, body, proof=proof) as (key, sent):
                if key is None and answered(sent.response) and proof:
                    return _verdict("inconclusive", "it said yes, but gave no ID to read back")
                if key is None:
                    continue
                path = _at(case.via.read, key)
                back = (await self._ask("GET", path, case.allowed, proof=proof)).response
                if answered(back) and all(json.dumps(text)[1:-1] in back.body for text in texts):
                    if proof:
                        return _verdict("flaw", f"{who.alias} created a record")
                    return _verdict("no_flaw", f"only {who.alias} could create a record")
        reason = "even the allowed user couldn't create a record that can be read back"
        return _verdict("inconclusive", f"{reason}. Another body may work")

    @asynccontextmanager
    async def _role_restored(
        self, spare: Account, grant: Route, admin: Account
    ) -> AsyncGenerator[Callable[[Account, str], Awaitable[str]]]:
        """Hand over a function that changes the spare account's role and reads it back."""
        _, before = await self._profile(spare)
        name, start = next((n, v) for n, v in before.items() if v == spare.role) if (
            spare.role in before.values()
        ) else ("", "")  # fmt: skip
        if not start or "id" not in before:
            raise ToolFault(f"{spare.alias} doesn't show its usual role and an ID")
        path, [word] = _at(grant, before["id"]), grant.body

        async def change(by: Account, role: str) -> str:
            await self._ask(grant.method, path, by, body={word: role}, proof=by is not admin)
            _, now = await self._profile(spare, proof=by is not admin)
            return str(now[name])

        async def undo() -> bool:
            _, now = await self._profile(spare)
            return now[name] == spare.role or await change(admin, spare.role) == spare.role

        async with self._undo(f"{spare.alias}: its role may have changed", undo):
            yield change

    async def _grant(self, case: AccessCase) -> AccessVerdict:
        assert case.via.admin
        admin, spare = case.via.admin, case.allowed
        async with self._role_restored(spare, case.route, admin) as change:
            if await change(case.denied, case.role) == case.role:
                return _verdict("flaw", f"{case.denied.alias} changed {spare.alias}'s role")
            if await change(admin, case.role) != case.role:
                return _verdict("inconclusive", "even the allowed user can't change the role")
        return _verdict("no_flaw", f"only {admin.alias} could change the role")

    async def _stale(self, case: AccessCase) -> AccessVerdict:
        assert case.via.admin and case.via.grant
        spare, admin, path = case.denied, case.via.admin, case.route.path
        query = self._query(case.route)
        async with self._role_restored(spare, case.via.grant, admin) as change:
            before = await self._ask("GET", path, spare, query=query)
            marker = canary(before.response)
            if not answered(before.response) or not marker:
                return _verdict("inconclusive", f"{spare.alias} can't see the page to start with")
            if await change(admin, case.role) != case.role:
                return _verdict("inconclusive", f"{admin.alias} couldn't change the role")
            await self._pause(self.access.table.role_change_seconds)
            after = await self._ask("GET", path, spare, query=query, proof=True)
            fresh = await self._ask("GET", path, spare, query=query, new_session=True)
        if marker in fresh.response.body:
            return _verdict("inconclusive", f"a new sign-in as {case.role} still shows the page")
        if after.session != before.session:
            return _verdict("inconclusive", "the old session had ended before it could be tried")
        if marker in after.response.body:
            return _verdict("flaw", "the old session still shows the page after the role was gone")
        return _verdict("no_flaw", f"the old session got status {after.response.status}")


__all__ = ["CheckResult", "Checker", "Leftovers", "Record", "Send", "Sent"]
