"""What every group of checks shares: sending, evidence, and putting things back."""

import json
import secrets
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, cast

from pydantic import BaseModel, ConfigDict

from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.compare import answered, data
from provenscan.checks.rbac.table import Access, Account
from provenscan.core.recipe import Hints, ProofRecipe
from provenscan.core.tools import ToolFault
from provenscan.gateway.models import Forge, SafeResponse, SignInAttempt, TokenInfo

Verdict = Literal["flaw", "no_flaw", "inconclusive", "needs_owner", "skipped", "blocked"]


@dataclass(frozen=True)
class Sent:
    evidence_id: str
    response: SafeResponse
    session: str = ""
    """A harmless name for the session that was used or opened."""
    token: TokenInfo | None = None
    """About that session's token, if it's a JSON Web Token."""


class Send(Protocol):
    async def __call__(
        self, method: str, path: str, *, query: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None, account: str | None = None,
        body: str | None = None, new_session: bool = False, session: str | None = None,
        attempt: SignInAttempt | None = None, keep_token: bool = False,
        forge: Forge | None = None,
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
    """The proof worked repeatedly, the controls held, and nothing in it rests on the AI's word."""
    design_risk: bool = False
    """The documents describe this behaviour, so a reviewer decides how serious it is."""
    rules_out: bool = False
    """It was skipped because the page works in a way that can't have this flaw."""
    recipe: ProofRecipe | None = None
    """How to repeat this case."""


class CaseChecker(Protocol):
    """One test's cases. The session offers these to the AI, and `checks-only` runs them all."""

    results: dict[str, CheckResult]

    @property
    def case_ids(self) -> list[str]: ...

    async def sections(self, entry: str) -> dict[str, Sequence[object]]:
        """Work out the cases, and say what can't be tested."""
        ...

    async def carry_out(self, case_id: str, hints: Hints) -> CheckResult: ...

    def endpoint(self, case_id: str) -> str:
        """The page that a case is about."""
        ...

    def find(self, recipe: ProofRecipe) -> str | None:
        """The ID that this case has now, once the cases are worked out."""
        ...


@dataclass
class Notes:
    proof: list[str] = field(default_factory=list[str])
    control: list[str] = field(default_factory=list[str])


def as_dict(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def new_mark() -> str:
    """Harmless text that nobody else could have written."""
    return f"PS-{secrets.token_hex(5).upper()}"


class Worker:
    """Sends requests, keeps the evidence, and undoes changes."""

    def __init__(
        self, access: Access, routes: list[Route], send: Send, leftovers: Leftovers,
    ) -> None:  # fmt: skip
        self.access, self.routes = access, routes
        self._send, self._left = send, leftovers
        self._notes = Notes()
        self.results: dict[str, CheckResult] = {}

    async def _ask(
        self, method: str, path: str, account: Account | None, *, proof: bool = False,
        query: Mapping[str, str] | None = None, headers: Mapping[str, str] | None = None,
        body: Mapping[str, object] | None = None, new_session: bool = False,
        session: str | None = None, attempt: SignInAttempt | None = None,
        keep_token: bool = False, forge: Forge | None = None,
    ) -> Sent:  # fmt: skip
        sent = await self._send(
            method, path, query=query, headers=headers, account=account.alias if account else None,
            body=None if body is None else json.dumps(body), new_session=new_session,
            session=session, attempt=attempt, keep_token=keep_token, forge=forge,
        )  # fmt: skip
        (self._notes.proof if proof else self._notes.control).append(sent.evidence_id)
        return sent

    def own_pages(self, account: Account) -> list[Route]:
        """Pages about the account itself, the plainest one first."""
        found = [
            route
            for route in self.routes
            if route.action == "read" and route.resource and not route.params and not route.query
            and self.access.decide(account.role, "read", route.resource).allow
            and self.access.decide(account.role, "read", route.resource).scope == "own"
        ]  # fmt: skip
        return sorted(found, key=lambda route: len(route.path))

    async def _profile(
        self, account: Account, *, proof: bool = False
    ) -> tuple[str, dict[str, Any]]:
        """The account's own page, and the name of the field that holds its role."""
        roles = set(self.access.roles)
        for page in self.own_pages(account):
            sent = await self._ask("GET", page.path, account, proof=proof)
            whole = as_dict(data(sent.response)) if answered(sent.response) else {}
            # Many products wrap what they send, as in {"data": {...}}.
            for mine in (whole, *map(as_dict, whole.values())):
                names = [n for n, v in mine.items() if isinstance(v, str) and v in roles]
                if names:
                    return names[0], mine
        raise ToolFault(f"no page shows {account.alias} its own role")

    @property
    def sign_outs(self) -> list[Route]:
        """The product's own sign-out requests."""
        found: list[Route] = []
        for route in self.routes:
            last = route.path.rsplit("/", 1)[-1].lower().replace("-", "").replace("_", "")
            if route.method == "POST" and last in ("logout", "signout"):
                found.append(route)
        return found

    async def sign_out(self, session: str) -> bool:
        """End a session with the first of them, and say whether the product agreed."""
        for route in self.sign_outs[:1]:
            try:
                reply = await self._ask("POST", route.path, None, session=session)
            except ToolFault:
                return False
            return answered(reply.response)
        return False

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
