"""A tester without an AI. It carries out every case that code can work out by itself.

It shows what the checks can do alone, and what an AI adds. It gets no answers, like any tester."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from time import time

from provenscan.core.engine import work_through
from provenscan.core.limits import PER_JOB, PER_RUN, Limits
from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, RunnerInfo, RunResult
from provenscan.core.session import JobSession, Library, Run
from provenscan.core.trace import Trace


async def drive(session: JobSession) -> None:
    session.check_tools(tool.name for tool in session.tools)  # no framework, so nothing is added
    await session.call("list_cases", {})
    for case in session.case_ids:
        await session.call("check_cases", {"cases": [case]})
    if session.case_ids:
        reason = "Code carried out every case that it could work out."
        await session.call("finish_test", {"status": "completed", "reason": reason})
    else:
        session.give_up("code found no case for this test in the owner's documents")


@dataclass(frozen=True)
class ChecksOnlyRunner:
    library: Library
    data: Path | None = None
    per_job: Limits = PER_JOB
    per_run: Limits = PER_RUN
    pause: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time

    info = RunnerInfo(name="checks-only", model="none", prompt="none", tokens_per_app=0)

    async def run(self, job: RunJob) -> RunResult:
        data = None if job.private else self.data
        run = Run(
            job, Ledger(data / "runs.db" if data else None), self.library,
            Trace(data / "traces" if data else None, job.run_id), self.per_job, self.per_run,
            pause=self.pause, clock=self.clock,
        )  # fmt: skip
        return await work_through(run, self.info, drive)
