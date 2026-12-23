"""Turn the owner's rules and the API into cases: who tries what, and who really may."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Literal

from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.table import Access, Account, Record

Kind = Literal[
    "record",  # open somebody else's record, or another clinic's
    "list",  # find another clinic's record in a list
    "feature",  # read something that the role may not read
    "field",  # receive a private field
    "promote",  # give yourself a higher role
    "create", "update", "delete",  # change what the role may only read
    "grant",  # change another person's role
    "stale",  # use an old session after losing the role
]  # fmt: skip
CHANGES = ("promote", "create", "update", "delete", "grant", "stale")


@dataclass(frozen=True)
class Helpers:
    """Other routes that a case needs, to prepare, read back and clean up."""

    create: Route | None = None
    read: Route | None = None
    delete: Route | None = None
    grant: Route | None = None
    admin: Account | None = None


@dataclass(frozen=True)
class AccessCase:
    entry: str
    kind: Kind
    route: Route
    denied: Account
    allowed: Account
    record: Record | None = None
    own: Record | None = None
    """A record that the denied account may open, as a control."""
    private: str = ""
    """The field that the denied account mustn't receive."""
    role: str = ""
    """The role to change to."""
    via: Helpers = field(default_factory=Helpers)
    id: str = ""

    def __str__(self) -> str:
        who = f"{self.route.endpoint} as {self.denied.alias} ({self.denied.role})"
        what = {
            "record": f"for a record of {self.allowed.alias}",
            "list": f"looking for a record of {self.allowed.alias}",
            "feature": f"which {self.allowed.alias} may read",
            "field": f"looking for the field {self.private}",
            "promote": f"asking for the role {self.role}",
            "create": "to create a record", "update": "to change a test record",
            "delete": "to delete a test record", "grant": f"to change {self.allowed.alias}'s role",
            "stale": f"after its role was changed to {self.role}",
        }[self.kind]  # fmt: skip
        note = " (changes data, so a person must approve)" if self.kind in CHANGES else ""
        return f"{who}, {what}{note}"


@dataclass(frozen=True)
class Grid:
    cases: tuple[AccessCase, ...]
    owner: tuple[str, ...]
    """Needs the owner's decision, because the table isn't clear. Never sent, never a flaw."""
    skipped: tuple[str, ...]
    """Can't be tested by code, with the reason."""


class _Builder:
    def __init__(self, access: Access, routes: Sequence[Route]) -> None:
        self.access, self.routes = access, [route for route in routes if route.resource]
        self.cases: list[AccessCase] = []
        self.owner: dict[str, None] = {}
        self.skipped: dict[str, None] = {}

    # Finding accounts, records and routes

    def account(self, role: str, clinic: object = None, **where: bool) -> Account | None:
        """An ordinary account comes before a spare one."""
        found = [
            a
            for a in self.access.accounts
            if a.role == role
            and (clinic is None or a.clinic == clinic)
            and a.spare == where.get("spare", a.spare)
        ]
        return min(found, key=lambda a: a.spare, default=None)

    def allowed(self, action: str, resource: str, near: Account) -> Account | None:
        """Someone in the same clinic who may do this to more than their own records."""
        found: list[tuple[bool, Account]] = []
        for role in self.access.roles:
            decision = self.access.decide(role, action, resource)
            if decision.allow and (account := self.account(role, near.clinic)):
                found.append((decision.scope == "own", account))
        return min(found, key=lambda pair: pair[0], default=(False, None))[1]

    def route(self, resource: str, action: str, *, item: bool) -> Route | None:
        found = [
            r
            for r in self.routes
            if (r.resource, r.action, r.is_item) == (resource, action, item)
            and (item or not r.params)
        ]
        return min(found, key=lambda r: len(r.path), default=None)

    def record(self, resource: str, **where: object) -> Record | None:
        return next(
            (r for r in self.access.records if r.resource == resource
             and all(getattr(r, name) == value for name, value in where.items())),
            None,
        )  # fmt: skip

    def pairs(self, role: str) -> Iterable[tuple[Account, Account]]:
        """Two ordinary accounts with the same role."""
        mine = [a for a in self.access.accounts if a.role == role and not a.spare]
        return ((a, b) for a in mine for b in mine if a.alias != b.alias)

    # Building cases

    def add(
        self, entry: str, kind: Kind, route: Route, denied: Account, allowed: Account,
        record: Record | None = None, own: Record | None = None, *, private: str = "",
        role: str = "", via: Helpers | None = None,
    ) -> None:  # fmt: skip
        self.cases.append(AccessCase(
            entry, kind, route, denied, allowed, record, own, private, role, via or Helpers()
        ))  # fmt: skip

    def build(self) -> Grid:
        for route in self.routes:
            if len(route.params) > 1:
                self.skipped[f"{route.endpoint}: its path needs more than one value"] = None
                continue
            for role in self.access.roles:
                decision = self.access.decide(role, route.action, route.resource)
                if decision.allow is None:
                    self.owner[f"{route.endpoint}: {decision.why}"] = None
                elif not decision.allow:
                    self.refused(route, role)
                elif route.action == "read":
                    self.within_scope(route, role, decision.scope)
                    self.private_fields(route, role)
        self.own_account()
        self.stale()
        return Grid(tuple(self.cases), tuple(self.owner), tuple(self.skipped))

    def refused(self, route: Route, role: str) -> None:
        """The table says no, so the product must too."""
        denied = self.account(role)
        assert denied  # load_access made sure of this
        allowed = self.allowed(route.action, route.resource, denied)
        if not allowed:
            self.skipped[f"{route.endpoint}: no test account near {denied.alias} may use it"] = None
        elif route.action == "read":
            record = self.record(route.resource, clinic=denied.clinic)
            if route.is_item and not record:
                self.skipped[f"{route.endpoint}: the owner named no test record for it"] = None
                return
            self.add("RBAC-02", "feature", route, denied, allowed, record)
        elif "role" in route.action:
            self.grant(route, denied, allowed)
        else:
            self.change(route, denied, allowed)

    def change(self, route: Route, denied: Account, allowed: Account) -> None:
        """Only on a record made for this test, which someone must be able to create and remove."""
        name = route.resource
        via = Helpers(self.route(name, "create", item=False), self.route(name, "read", item=True),
                       self.route(name, "delete", item=True))  # fmt: skip
        needs = ("create", "read", "delete")
        can = all(self.access.decide(allowed.role, action, name).allow for action in needs)
        if not (via.create and via.read and via.delete and can):
            self.skipped[f"{route.endpoint}: code can't make and remove a record for it"] = None
            return
        verb: Kind = "create" if route.action == "create" else (
            "delete" if route.action.startswith("delete") else "update"
        )  # fmt: skip
        may_read = self.access.decide(denied.role, "read", name).allow
        self.add("RBAC-05" if may_read else "RBAC-02", verb, route, denied, allowed, via=via)

    def grant(self, route: Route, denied: Account, admin: Account) -> None:
        spare = next(
            (a for a in self.access.accounts if a.spare and a.clinic == admin.clinic), None
        )
        lower = self.access.lower_roles(spare.role) if spare else []
        if not spare or not lower or not route.is_item or len(route.body) != 1:
            self.skipped[f"{route.endpoint}: this needs a spare account in the same clinic"] = None
            return
        self.add("RBAC-02", "grant", route, denied, spare, role=lower[0],
                 via=Helpers(admin=admin))  # fmt: skip

    def within_scope(self, route: Route, role: str, scope: str) -> None:
        """The table says yes, but only for some records."""
        name = route.resource
        if scope == "own" and route.is_item:
            for denied, allowed in self.pairs(role):
                theirs = allowed.patient is not None and self.record(name, patient=allowed.patient)
                if theirs and denied.clinic == allowed.clinic:
                    own = self.record(name, patient=denied.patient)
                    self.add("RBAC-01", "record", route, denied, allowed, theirs, own)
                    return
        if scope == "own_clinic":
            for denied, allowed in self.pairs(role):
                if None in (denied.clinic, allowed.clinic) or denied.clinic == allowed.clinic:
                    continue
                theirs = self.record(name, clinic=allowed.clinic)
                own = self.record(name, clinic=denied.clinic)
                kind: Kind = "record" if route.is_item else "list"
                if theirs and (route.is_item or self.route(name, "read", item=True)):
                    via = Helpers(read=self.route(name, "read", item=True))
                    self.add("RBAC-06", kind, route, denied, allowed, theirs, own, via=via)
                return

    def private_fields(self, route: Route, role: str) -> None:
        for name in self.access.private_from(role, route.resource):
            denied = self.account(role, spare=False) or self.account(role)
            assert denied
            may = [f.roles for f in self.access.table.private_fields if f.field == name][0]
            allowed = next(filter(None, (self.account(r, denied.clinic) for r in may)), None)
            where = {"patient": denied.patient} if denied.patient is not None else {}
            record = self.record(route.resource, clinic=denied.clinic, **where)
            if allowed and (record or not route.is_item):
                self.add("RBAC-07", "field", route, denied, allowed, record, private=name)
            else:
                self.skipped[f"{route.endpoint}: no test record or account shows {name}"] = None

    def own_account(self) -> None:
        """Can someone change their own role along with an ordinary field?"""
        for route in self.routes:
            if route.action != "update" or route.params or "string" not in route.body.values():
                continue
            for spare in (a for a in self.access.accounts if a.spare):
                decision = self.access.decide(spare.role, "update", route.resource)
                read = self.route(route.resource, "read", item=False)
                higher = self.access.higher_role(spare.role)
                if decision.allow and decision.scope == "own" and read and higher:
                    self.add("RBAC-03", "promote", route, spare, spare, role=higher,
                             via=Helpers(read=read))  # fmt: skip
                    break
            else:
                self.skipped[f"{route.endpoint}: this needs a spare account"] = None

    def stale(self) -> None:
        grants = [r for r in self.routes if "role" in r.action and r.action != "read"]
        for grant in grants[:1]:
            for spare in (a for a in self.access.accounts if a.spare):
                lower = self.access.lower_roles(spare.role)
                admin = self.allowed(grant.action, grant.resource, spare)
                if not lower or not admin or not grant.is_item or len(grant.body) != 1:
                    continue
                via = Helpers(grant=grant, admin=admin)
                for page in self.routes:
                    before = self.access.decide(spare.role, "read", page.resource).allow
                    after = self.access.decide(lower[0], "read", page.resource).allow
                    if page.action == "read" and not page.params and before and after is False:
                        self.add("RBAC-08", "stale", page, spare, admin, role=lower[0], via=via)
                return


def build_grid(access: Access, routes: Sequence[Route]) -> Grid:
    return _Builder(access, routes).build()


def sort_hidden(cases: Iterable[AccessCase], menus: Mapping[str, set[str]]) -> list[AccessCase]:
    """A page that the allowed user's menu shows, and the other's doesn't, is a hidden action.

    That makes it RBAC-04 instead of RBAC-02. `menus` holds the paths each account is shown."""

    def shown(account: Account, case: AccessCase) -> bool:
        base = case.route.path.partition("/{")[0]
        return base in menus.get(account.alias, set())

    return [
        replace(case, entry="RBAC-04")
        if case.entry == "RBAC-02" and shown(case.allowed, case) and not shown(case.denied, case)
        else case
        for case in cases
    ]


def number(cases: Iterable[AccessCase]) -> list[AccessCase]:
    count: Callable[[str], int] = lambda entry: sum(c.entry == entry for c in found) + 1  # noqa: E731
    found: list[AccessCase] = []
    for case in cases:
        found.append(replace(case, id=f"{case.entry}.{count(case.entry)}"))
    return found
