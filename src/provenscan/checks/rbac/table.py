"""The owner's rules: who may do what, with which test accounts and test records."""

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

SCOPES = ("own", "own_clinic", "any")


class TableError(Exception):
    """The owner's documents can't be used for access tests. The message says why."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Rule(_Strict):
    role: str
    action: str
    resource: str
    scope: str = "any"
    """`own`, `own_clinic` or `any`. Another word is unclear, so the owner must decide."""
    allow: bool


class PrivateField(_Strict):
    """A field that only some of the roles that can open a record may receive."""

    resource: str
    field: str
    roles: tuple[str, ...]


class Account(_Strict):
    alias: str
    role: str
    clinic: int | str | None = None
    """The clinic, client or company that it belongs to."""
    patient: int | str | None = None
    """The person whose records are its own, if any."""
    spare: bool = False
    """Set aside for tests that change its role. It's put back afterwards."""


class Record(_Strict):
    """A made-up record that may be opened, and whose it is."""

    resource: str
    id: int | str
    clinic: int | str | None = None
    patient: int | str | None = None
    marker: str = Field(default="", description="Unique text in it, if code can't find some")


class PermissionTable(_Strict):
    rules: tuple[Rule, ...] = Field(min_length=1)
    private_fields: tuple[PrivateField, ...] = ()
    role_change_seconds: int = Field(default=0, ge=0, le=120)
    """How long the owner says that a changed role may take to have effect."""
    clock_difference_seconds: int = Field(default=60, ge=0, le=300)
    """How long after its end a token may still work, because clocks differ a little."""


@dataclass(frozen=True)
class Decision:
    """`allow` is None if the table doesn't give a clear answer."""

    allow: bool | None
    scope: str = ""
    why: str = ""


@dataclass(frozen=True)
class Access:
    """Everything the owner said about access, checked."""

    table: PermissionTable
    accounts: tuple[Account, ...]
    records: tuple[Record, ...]

    @property
    def roles(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(rule.role for rule in self.table.rules))

    @property
    def resources(self) -> dict[str, set[str]]:
        """Each resource with its actions."""
        found: dict[str, set[str]] = defaultdict(set)
        for rule in self.table.rules:
            found[rule.resource].add(rule.action)
        return dict(found)

    def decide(self, role: str, action: str, resource: str) -> Decision:
        """A missing or contradictory rule is never read as a no."""
        rules = {
            (r.allow, r.scope)
            for r in self.table.rules
            if (r.role, r.action, r.resource) == (role, action, resource)
        }
        what = f"{role} may {action} {resource}"
        if not rules:
            return Decision(None, why=f"no rule says whether {what}")
        if len(rules) > 1:
            return Decision(None, why=f"the rules disagree on whether {what}")
        [(allow, scope)] = rules
        if allow and scope not in SCOPES:
            return Decision(None, why=f"the rule on whether {what} has the unclear scope {scope!r}")
        return Decision(allow, scope)

    def rights(self, role: str) -> set[tuple[str, str]]:
        return {
            (action, resource)
            for resource, actions in self.resources.items()
            for action in actions
            if self.decide(role, action, resource).allow
        }

    def lower_roles(self, role: str) -> list[str]:
        """Roles that may do less and nothing more, the closest one first."""
        mine = self.rights(role)
        lower = [other for other in self.roles if self.rights(other) < mine]
        return sorted(lower, key=lambda other: -len(self.rights(other)))

    def higher_role(self, role: str) -> str | None:
        """The role with the most rights that this one doesn't have."""
        mine = self.rights(role)
        gains = {other: len(self.rights(other) - mine) for other in self.roles if other != role}
        best = max(gains, key=lambda other: gains[other], default=None)
        return best if best and gains[best] else None

    def private_from(self, role: str, resource: str) -> list[str]:
        """Fields of this resource that the role must not receive."""
        return [
            f.field
            for f in self.table.private_fields
            if f.resource == resource and role not in f.roles
        ]


def _readable(error: ValidationError) -> str:
    first = error.errors()[0]
    return f"{'.'.join(map(str, first['loc']))}: {first['msg']}"


def load_access(
    permissions: dict[str, Any], accounts: list[dict[str, Any]], records: list[dict[str, Any]]
) -> Access:
    """Check the owner's documents before any access test. Refuse them if a test couldn't work."""
    try:
        access = Access(
            PermissionTable.model_validate(permissions),
            tuple(Account.model_validate(one) for one in accounts),
            tuple(Record.model_validate(one) for one in records),
        )
    except ValidationError as error:
        where = "permission table, accounts or test records"
        raise TableError(f"the {where} can't be read: {_readable(error)}") from None
    aliases = [account.alias for account in access.accounts]
    if len(set(aliases)) != len(aliases):
        raise TableError("two test accounts have the same alias")
    if gaps := set(access.roles) - {account.role for account in access.accounts}:
        raise TableError(f"there is no test account for: {', '.join(sorted(gaps))}")
    if len({(a.clinic, a.patient) for a in access.accounts} - {(None, None)}) < 2:
        raise TableError("at least two test accounts must have separate records")
    return access
