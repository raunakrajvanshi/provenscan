"""A findings desk for a stand-in clinic: run the checks, repeat the proofs, repair, retest."""

import asyncio
from pathlib import Path

from practice_app.app import verifiers
from practice_app.app.flaws import FlawSet
from provenscan.consent.store import Store
from provenscan.core.planner import CandidateFinding
from provenscan.core.recipe import ProofRecipe
from provenscan.core.runner import RunJob
from provenscan.findings.models import Finding, Versions
from provenscan.findings.replay import Replay, Replayer
from provenscan.findings.service import FindingsService
from provenscan.gateway.models import Limits
from tests import library_world
from tests.clinic_world import ClinicWorld
from tests.consent_samples import OWNER
from tests.jwt_world import JwtWorld
from tests.sql_world import SqlWorld

REVIEWER = "Rita Reviewer"


def versions(product: str = "1.0") -> Versions:
    return Versions(product=product, code="abc", library="def", tester="checks-only")


def world_for(folder: Path, *flaws: str) -> ClinicWorld:
    area = flaws[0].partition("-")[0]
    if area == "JWT":
        return JwtWorld(folder, *flaws)
    return SqlWorld(folder, *flaws) if area == "SQLI" else ClinicWorld(folder, *flaws)


class Desk:
    def __init__(self, world: ClinicWorld) -> None:
        self.world = world
        self.service = FindingsService(
            Store(world.folder / "findings.db", about="findings"), world.library,
            clock=lambda: world.live.now,
        )  # fmt: skip
        self.replayer = Replayer(
            world.library, world.ledger(), pause=self._pause,
            clock=lambda: world.live.now.timestamp(),
        )  # fmt: skip

    async def _pause(self, seconds: float) -> None:
        self.world.live.wait(seconds)

    async def allowed(self) -> str:
        decision = self.world.live.consent.check(self.world.live.consent_id)
        return "" if decision.allowed else decision.reason

    def job(self) -> RunJob:
        """Replays have a gateway run of their own."""
        live = self.world.live
        live.run = live.control.start_run(live.consent_id, OWNER, Limits(per_second=10)).id
        return self.world.job(allowed=self.allowed)

    def find(self, *entries: str) -> list[Finding]:
        """Run the checks and take in what they claim."""
        live = self.world.live
        live.run = live.control.start_run(live.consent_id, OWNER, Limits(per_second=10)).id
        self.world.go(*entries)
        self.service.collect(self.world.ledger(), live.run, "clinic", versions())
        return self.service.findings("clinic")

    def prove(self, *, again: bool = False) -> list[Finding]:
        job = self.job()
        return asyncio.run(self.service.prove(job, self.replayer, versions(), again=again))

    def confirmed(self, *entries: str) -> Finding:
        self.find(*entries)
        [finding] = self.prove()
        return self.service.confirm(finding.id, REVIEWER)

    def retest(self, finding: Finding, product: str = "2.0") -> Finding:
        job = self.job()
        return asyncio.run(
            self.service.retest(finding.id, job, self.replayer, versions(product))
        )  # fmt: skip

    def flaws(self, *flaws: str) -> None:
        """A new version of the product, with these loopholes."""
        clinic = self.world.clinic
        clinic.flaws = set(flaws)
        if isinstance(self.world, JwtWorld):
            chosen = FlawSet(flaws={one: True for one in flaws})
            self.world.clinic.tokens = verifiers.TokenService(
                chosen, 5, self.world.clinic.revoked.__contains__
            )

    def last(self, finding: Finding) -> str:
        return self.service.history(finding.id)[-1].action


# For rules that don't need a product


def claim(
    endpoint: str = "GET /notes/{id}", entry: str = "RBAC-01", *, case: str = "", code: bool = True,
    proven: bool = True, design_risk: bool = False,
) -> CandidateFinding:  # fmt: skip
    recipe = ProofRecipe(test=entry, finds=entry, endpoint=endpoint, case=case or endpoint)
    return CandidateFinding(
        entry_id=entry, endpoint=endpoint, accounts=("a", "b"), claim="it can be read",
        evidence_ids=(), control_evidence_ids=(), proven=proven and code, design_risk=design_risk,
        recipe=recipe if code else None,
    )  # fmt: skip


class Scripted(Replayer):
    """Answers from `says`, by endpoint. Without an entry there, every proof works."""

    says: dict[str, Replay]

    def __init__(self, says: dict[str, Replay] | None = None) -> None:
        super().__init__(library_world.catalogue())  # pyright: ignore[reportArgumentType]
        object.__setattr__(self, "says", says or {})

    async def prove(self, job: RunJob, recipe: ProofRecipe, worked: int = 0) -> Replay:
        return self.says.get(recipe.endpoint, Replay("works", "it was read", worked=2))

    async def retest(self, job: RunJob, recipe: ProofRecipe) -> Replay:
        return await self.prove(job, recipe)
