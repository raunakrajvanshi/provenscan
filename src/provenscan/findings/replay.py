"""Repeat one proof through the gateway. No model takes part, and nothing is left from before."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from time import time
from typing import Literal

from provenscan.checks.jwt.run import Known
from provenscan.checks.rbac.compare import answered
from provenscan.checks.rbac.table import TableError
from provenscan.checks.shared import CheckResult
from provenscan.checks.sqli.run import TEXT_TESTS
from provenscan.core.limits import PER_JOB
from provenscan.core.planner import Ledger
from provenscan.core.recipe import ProofRecipe
from provenscan.core.runner import RunJob
from provenscan.core.session import JobSession, Library, Run
from provenscan.core.tools import ToolFault
from provenscan.core.trace import Trace
from provenscan.findings.models import Exchange
from provenscan.library.catalogue import LibraryError

NEEDED, MOST_EXCHANGES = 2, 12
# The same case can be in either, because only the product's own menu tells them apart.
_SAME = ("RBAC-02", "RBAC-04")

Outcome = Literal["works", "gone", "unclear", "held"]


@dataclass(frozen=True)
class Replay:
    """What repeating a proof showed."""

    outcome: Outcome
    """`held` means that consent, a limit or a missing approval kept us from finding out."""
    reason: str
    accounts: tuple[str, ...] = ()
    exchanges: tuple[Exchange, ...] = ()
    left_out: int = 0
    entry_id: str = ""
    worked: int = 0
    """How many replays have worked so far, for a proof."""


async def consent_missing(job: RunJob) -> str:
    """Why testing isn't allowed right now, or an empty text. Any doubt means no."""
    if job.allowed is None:
        return "consent can't be checked"
    try:
        return await job.allowed()
    except Exception:
        return "consent couldn't be checked"


@dataclass(frozen=True)
class Replayer:
    library: Library
    ledger: Ledger = field(default_factory=lambda: Ledger(None))
    """Only for what couldn't be put back in the product."""
    trace: Trace = field(default_factory=lambda: Trace(None, "replay"))
    pause: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time
    seconds: float = PER_JOB.seconds

    async def prove(self, job: RunJob, recipe: ProofRecipe, worked: int = 0) -> Replay:
        """It must work twice, and be the same flaw both times. `worked` counts earlier replays."""
        found = Replay("works", "it was repeated before", worked=worked)
        while found.outcome == "works" and found.worked < NEEDED:
            before = found.worked
            found = replace(await self._same(job, recipe), worked=before)
            if found.outcome == "works":
                found = replace(found, worked=before + 1)
            elif before and found.outcome != "held":
                reason = f"it worked once, but not when it was repeated: {found.reason}"
                found = replace(found, outcome="unclear", reason=reason, worked=0)
        return found

    async def retest(self, job: RunJob, recipe: ProofRecipe) -> Replay:
        """One success is enough to say that it's still there. "Gone" needs a clear no twice.

        Hiding a database error doesn't repair the command, so the other ways to show an
        injection in the same input are tried too."""
        first = await self._once(job, recipe)
        found = await self._once(job, recipe) if first.outcome == "gone" else first
        if found.outcome != "gone":
            return found
        for test in TEXT_TESTS if recipe.test in TEXT_TESTS else ():
            if test != recipe.test:
                other = await self._once(job, recipe.model_copy(update={"test": test}))
                if other.outcome in ("works", "held"):
                    return replace(other, reason=f"with {test}: {other.reason}")
        return found

    async def _same(self, job: RunJob, recipe: ProofRecipe) -> Replay:
        found = await self._once(job, recipe)
        if found.outcome == "works" and found.entry_id not in _tests(recipe.finds):
            reason = f"this time it showed {found.entry_id} and not {recipe.finds}"
            return replace(found, outcome="unclear", reason=reason)
        return found

    async def _once(self, job: RunJob, recipe: ProofRecipe) -> Replay:
        """From nothing: a new check, new sessions and new controls."""
        if why_not := await consent_missing(job):
            return Replay("held", why_not)
        found = Replay("unclear", "the case wasn't tried")
        for test in _tests(recipe.test):
            found, missing = await self._case(job, recipe, test)
            if not missing:
                break
        return found

    async def _case(self, job: RunJob, recipe: ProofRecipe, test: str) -> tuple[Replay, bool]:
        # The token tests look at every page first. Here, only one page matters.
        others = {f"GET {path}": "it isn't part of this proof" for path in job.pack.openapi["paths"]
                  if f"GET {path}" != recipe.endpoint}  # fmt: skip
        run = Run(job, self.ledger, self.library, self.trace, pause=self.pause, clock=self.clock,
                  known=Known(closed=others))  # fmt: skip
        try:
            session = JobSession(run, self.library.get(test))
        except (LibraryError, TableError) as error:
            return Replay("held", str(error)), False
        try:
            async with asyncio.timeout(self.seconds):
                result = await session.repeat(recipe)
        except TimeoutError:
            return Replay("held", "the time limit was reached"), False
        except ToolFault as fault:
            reason = str(self.trace.clean(str(fault).partition("\nThe reply before")[0]))
            return Replay("held" if _was_held(session) else "unclear", reason), False
        if isinstance(result, str):
            return Replay("held" if _was_held(session) else "unclear", result), True
        return self._judge(session, result), False

    def _judge(self, session: JobSession, result: CheckResult) -> Replay:
        exchanges, left_out = self._evidence(session, result)
        controls = [session.exchange(name)[2] for name in result.control_evidence_ids]
        reason = str(self.trace.clean(result.reason))
        outcome: Outcome = "unclear"
        if result.verdict == "flaw":
            outcome = "works"
        elif result.verdict == "no_flaw" or result.rules_out:
            outcome = "gone"
        elif _was_held(session):
            outcome = "held"
        if outcome in ("works", "gone") and not any(map(answered, controls)):
            outcome, reason = "unclear", f"no control got an ordinary reply, although {reason}"
        return Replay(outcome, reason, result.accounts, exchanges, left_out, result.entry_id)

    def _evidence(
        self, session: JobSession, result: CheckResult
    ) -> tuple[tuple[Exchange, ...], int]:
        """The first controls and the last proofs, because the deciding request comes last."""
        control, proof = result.control_evidence_ids, result.evidence_ids
        chosen = [("control", one) for one in control[:MOST_EXCHANGES]]
        chosen += [("proof", one) for one in proof[-MOST_EXCHANGES:]]
        found: list[Exchange] = []
        for part, name in chosen:
            request, body, response = session.exchange(name)
            clean = self.trace.clean
            found.append(Exchange(
                id=name, part="control" if part == "control" else "proof", request=clean(request),
                body=clean(body), status=response.status, reply=clean(response.body),
            ))  # fmt: skip
        return tuple(found), len(control) + len(proof) - len(found)


def _tests(entry_id: str) -> tuple[str, ...]:
    if entry_id not in _SAME:
        return (entry_id,)
    return (entry_id, *(one for one in _SAME if one != entry_id))


def _was_held(session: JobSession) -> bool:
    return session.stopped_by_rule or session.over is not None
