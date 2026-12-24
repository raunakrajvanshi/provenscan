"""Reviewed findings of invented projects, for learning. The proofs are scripted."""

import asyncio
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, TesterPack
from provenscan.findings.models import Exchange, Finding
from provenscan.findings.replay import Replay
from provenscan.findings.service import FindingsService
from provenscan.learning.bundle import Bundle, Rates, Share, Verdict
from provenscan.learning.feedback import Features, Feedback
from provenscan.learning.lessons import Lesson
from provenscan.learning.service import Learning
from tests import library_world
from tests.consent_samples import LEAD, OWNER, START, request
from tests.findings_world import REVIEWER, Scripted, claim, versions

CLINIC, SHOP = "Clinic booking app", "Shop"
PUBLIC = "The permission table lists these fields as public"
REASONS = (
    PUBLIC, "These fields are public in the permission table",
    "Public fields, see the permission table",
)  # fmt: skip


def replay(shown: str = '{"note": "secret of a"}', control: str = '{"error": "no"}') -> Replay:
    parts: tuple[tuple[Any, str, int], ...] = (("control", control, 200), ("proof", shown, 200))
    return Replay("works", "it was read", worked=2, exchanges=tuple(
        Exchange(id=f"X-{part}", part=part, request="GET /notes/7", status=status, reply=text)
        for part, text, status in parts
    ))  # fmt: skip


class Classroom:
    def __init__(self, folder: Path, texts: Iterable[str] = ()) -> None:
        self.folder, self.now = folder, START + timedelta(hours=1)
        self.consent = ConsentService(Store(folder / "consent.db"), self.clock)
        self.consent.set_policy("Setup", "first lead", add_lead=LEAD)
        self.ledger = Ledger(None)
        self.findings = FindingsService(
            Store(folder / "findings.db", about="findings"),
            library_world.catalogue("RBAC-07", "JWT-03", "SQLI-01"), self.clock,
        )  # fmt: skip
        self.protected, self._number = "p1", 0
        self.path = folder / "learning.db"
        self.learning = Learning(
            Store(self.path, about="learning"), self.findings, self.consent, lambda _: texts,
            self.clock, lambda: self.protected,
        )  # fmt: skip
        self.permission(CLINIC)

    def clock(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now

    def permission(self, project: str, owner: str = OWNER) -> None:
        made = self.consent.create(request(project=project, owner=owner), owner)
        self.consent.approve(made.id, "owner", owner)
        self.consent.approve(made.id, "security", LEAD)

    def found(
        self, project: str = CLINIC, entry: str = "RBAC-07", using: Replay | None = None
    ) -> Finding:
        """A new finding that code has proven."""

        async def ask(_: Any) -> Any:  # noqa: ANN401
            raise AssertionError("nothing may be sent here")

        async def allowed() -> str:
            return ""

        self._number += 1
        run, place = f"R-{self._number}", f"GET /page{self._number}/{{id}}"
        self.ledger.add_candidate(run, claim(place, entry))
        self.findings.collect(self.ledger, run, project, versions())
        job = RunJob(run, project, "http://app",
                     TesterPack(openapi={"paths": {}}, permissions={}, accounts=[]), (), ask,
                     allowed=allowed)  # fmt: skip
        done = asyncio.run(
            self.findings.prove(job, Scripted({place: using or replay()}), versions())
        )
        return next(one for one in done if one.proofs[0].endpoint == place)

    def rejected(
        self, reasons: Sequence[str] = REASONS, project: str = CLINIC, **more: Any  # noqa: ANN401
    ) -> list[Finding]:  # fmt: skip
        return [self.findings.reject(self.found(project, **more).id, REVIEWER, reason)
                for reason in reasons]  # fmt: skip

    def draft(self, project: str = CLINIC) -> Lesson:
        """Three alike decisions, and the lesson that follows."""
        self.rejected(project=project)
        self.learning.collect(project)
        [lesson] = self.learning.propose()
        return lesson

    def approved(self, project: str = CLINIC) -> Lesson:
        return self.learning.approve(self.draft(project).id, LEAD)

    def release(self) -> Bundle:
        """A new bundle that did better in the evaluation."""
        bundle = self.learning.build(LEAD)
        live = self.learning.live().bundle
        assert not self.learning.settle(verdict(bundle, live.version if live else 0), LEAD)
        return bundle


def verdict(bundle: Bundle, live: int = 0, **changes: Any) -> Verdict:  # noqa: ANN401
    details: dict[str, Any] = {
        "version": bundle.version, "digest": bundle.digest, "protected": bundle.protected,
        "compared_with": live, "apps": "s1", "tester": "student", "exam_passed": True, "at": START,
        "without": rates((8, 10), (8, 10)), "with_it": rates((9, 10), (9, 10)),
    }  # fmt: skip
    return Verdict.model_validate(details | changes)


def rates(found: tuple[int, int], real: tuple[int, int]) -> Rates:
    return Rates(found=Share(part=found[0], whole=found[1]),
                 real=Share(part=real[0], whole=real[1]))  # fmt: skip


def feedback(number: int, *, wrong: bool, project: str = CLINIC, **changes: Any) -> Feedback:  # noqa: ANN401
    """A false alarm shows nearly the same reply as its control."""
    numbers = {"entry": "RBAC-07", "strength": 0.2, "control": 1, "consistency": 1,
               "difference": 0.05 if wrong else 0.8}  # fmt: skip
    details: dict[str, Any] = {
        "id": f"FB-{number}", "project": project, "finding": f"F-{number:04}", "entry": "RBAC-07",
        "action": "reject" if wrong else "confirm", "by": REVIEWER, "reason": "",
        "at": START + timedelta(minutes=number), "versions": versions(),
        "features": Features.model_validate(numbers),
    }  # fmt: skip
    return Feedback.model_validate(details | changes)


def many(count: int = 60, projects: int = 3) -> list[Feedback]:
    """Every third finding is a false alarm."""
    return [feedback(n, wrong=n % 3 == 0, project=f"p{n % 7 % projects}") for n in range(count)]
