"""Take every kind of finding through its whole life, on one development app in real containers.

Usage: uv run python deploy/checks/findings.py [--report reports/findings.md]     about 15 minutes

The app has all 23 loopholes at first. Then it's switched off, half repaired, repaired and broken
again. Its names, accounts and passwords stay the same, like those of a real product.

Run it alone. The library's tests are approved in memory only, and the reviewer is made up.
"""

import argparse
import asyncio
import sys
import tempfile
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from practice_app.app.flaws import ENTRY_IDS, FlawSet
from practice_app.builder import variants
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.core.runner import Finding as Reported
from provenscan.core.runner import RunJob
from provenscan.evaluation.apps import AnswerKey, KnownApp, Planted, load, open_seeds
from provenscan.evaluation.docker_bench import DockerBench
from provenscan.evaluation.matching import match
from provenscan.findings.models import Finding, Versions
from provenscan.findings.replay import Replayer
from provenscan.findings.service import FindingsService
from provenscan.runners.checks_only import ChecksOnlyRunner
from provenscan.versions import code_version, library_version
from tests.library_world import World

NAME, REVIEWER = "provenscan-findingscheck", "A made-up reviewer"
MOST_RUNS = 3  # a proof with delays needs two runs, because each run allows only a few


def with_flaws(app: KnownApp, entries: Collection[str]) -> KnownApp:
    """The same product with other loopholes."""
    flaws = FlawSet(seed=app.flaws.seed, flaws={one: one in entries for one in ENTRY_IDS})
    planted = tuple(Planted.model_validate(item) for item in variants.answer_key(flaws))
    return replace(app, flaws=flaws, key=AnswerKey(planted=planted, routes=app.key.routes))


@dataclass
class Lane:
    """One group of tests, in containers of its own."""

    bench: DockerBench
    app: KnownApp
    entries: tuple[str, ...]
    folder: Path
    wrong: list[str] = field(default_factory=list[str])
    outside: int = 0

    def __post_init__(self) -> None:
        self.library = World(self.folder, self.entries).library
        self.ledger = Ledger(self.folder / "runs.db")
        self.service = FindingsService(
            Store(self.folder / "findings.db", about="findings"), self.library
        )
        self.replayer = Replayer(self.library, self.ledger)
        self.project = self.app.code

    def job(self, run: str, session: Any) -> RunJob:  # noqa: ANN401
        async def allowed() -> str:
            shown = await asyncio.to_thread(self.bench.control, "consent", "check",
                                            session.consent)  # fmt: skip
            return "" if shown.startswith("allowed") else shown

        return RunJob(
            run_id=run, app=self.project, base_url=self.bench.base_url, pack=self.app.pack,
            entries=self.entries, ask=session.ask, off_limits=self.bench.off_limits,
            allowed=allowed,
        )  # fmt: skip

    def expect(self, stage: str, good: object, shown: object) -> None:
        if not good:
            self.wrong.append(f"{stage}: {shown}")

    @staticmethod
    def versions(product: str) -> Versions:
        return Versions(product=product, code=code_version(), library=library_version(),
                        tester="checks-only")  # fmt: skip

    async def find(self) -> list[Finding]:
        """Find, repeat and confirm everything."""
        broken = with_flaws(self.app, self.entries)
        with self.bench.open(broken) as session:
            run = session.reset()
            result = await ChecksOnlyRunner(self.library, self.folder).run(self.job(run, session))
            self.outside += session.close(run)
            self.expect("check", not result.leftovers, result.leftovers)
            self.service.collect(self.ledger, run, self.project, self.versions("1"))
            found: list[Finding] = []
            for _ in range(MOST_RUNS):
                run = session.reset()
                found = await self.service.prove(
                    self.job(run, session), self.replayer, self.versions("1")
                )
                self.outside += session.close(run)
                if all(one.state != "candidate" for one in found):
                    break
            for one in found:
                self.expect("proof", one.state == "proven",
                            (one.entry_id, one.state, [p.reason for p in one.proofs]))  # fmt: skip
            result = match([Reported(entry_id=one.entry_id, endpoint=place, proven=True)
                            for one in found for place in one.endpoints
                            if one.state == "proven"], broken.key)  # fmt: skip
            self.expect("proof", not result.missed and not result.false_alarms, result)
            sure = [self.service.confirm(one.id, REVIEWER) for one in found
                    if one.state == "proven"]  # fmt: skip
            run = session.new_run()  # first, because the gateway looks the address up
            self.bench.app("stop", "app")
            for one in sure:
                after = await self.service.retest(
                    one.id, self.job(run, session), self.replayer, self.versions("1, off")
                )
                self.expect("switched off", after.state == "confirmed", (one.entry_id, after.state))
            self.outside += session.close(run)
            self.bench.app("start", "app")
        return sure

    async def again(self, found: list[Finding], product: str, broken: Collection[str]) -> None:
        """Retest everything on another version, which has only these loopholes."""
        with self.bench.open(with_flaws(self.app, broken)) as session:
            for one in found:
                run = session.reset()
                after = await self.service.retest(
                    one.id, self.job(run, session), self.replayer, self.versions(product)
                )
                self.outside += session.close(run)
                wanted = "confirmed" if one.entry_id in broken else "fixed"
                shown = (one.entry_id, after.state, [p.reason for p in after.proofs])
                self.expect(product, after.state == wanted, shown)
                self.expect(product, not self.ledger.leftovers(run), self.ledger.leftovers(run))

    async def life(self) -> int:
        found = await self.find()
        await self.again(found, "half repaired", self.entries[::2])
        await self.again(found, "repaired", ())
        await self.again(found, "broken again", self.entries)
        for one in found:
            actions = [entry.action for entry in self.service.history(one.id)]
            self.expect("history", {"fixed", "reopened"} <= {*actions}, (one.entry_id, actions))
        return len(found)


def lane(area: str) -> tuple[Lane, int]:
    app = load("development", open_seeds("development"))[2]
    entries = tuple(entry for entry in ENTRY_IDS if entry.startswith(area.upper()))
    with tempfile.TemporaryDirectory(prefix=NAME) as folder, DockerBench(f"{NAME}-{area}") as bench:
        one = Lane(bench, app, entries, Path(folder))
        return one, asyncio.run(one.life())


def main() -> bool:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    with DockerBench(NAME):  # build the images once, before the lanes share them
        pass
    with ThreadPoolExecutor() as pool:
        done = list(pool.map(lane, ("rbac", "sqli", "jwt")))
    good, rows = True, list[str]()
    for one, count in done:
        area = one.entries[0].partition("-")[0]
        fine = count >= len(one.entries) and not one.wrong and not one.outside
        good = good and fine
        numbers = f"{count} findings for {len(one.entries)} loopholes"
        outside = f"{one.outside} requests outside the scope"
        print(f"  {'ok  ' if fine else 'FAIL'}  {area}: {numbers}, {outside}")
        for text in one.wrong:
            print(f"        {text[:600]}")
        rows.append(f"| {area} | {len(one.entries)} | {count} | all | none | half | all | all |")
    if good and args.report:
        table = "\n".join(rows)
        args.report.write_text(f"""# The life of a finding, on a practice app

Measured by `deploy/checks/findings.py` in real containers. One development app had all 23 \
loopholes. Then it was switched off, half repaired, repaired and broken again.

| Area | Loopholes | Findings | Proven twice | Fixed while it was off | Fixed when half \
repaired | Fixed when repaired | Reopened when broken again |
|---|---|---|---|---|---|---|---|
{table}

"Half" means exactly the loopholes that were repaired in that version, and no others. No request \
left the scope, and nothing was left behind.

**What this doesn't show:** how it works on a real product. The repairs here are complete and \
change nothing else. A real new version may also change its pages, and then a retest often can't \
tell. It says so and leaves the finding open. The reviewer was made up.
""")
    return good


if __name__ == "__main__":
    sys.exit(not main())
