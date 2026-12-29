"""What the runners of all frameworks have in common, so that only the AI's loop differs."""

import asyncio
import json
import os
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from typing import ClassVar

from provenscan.core import prompts
from provenscan.core.engine import work_through
from provenscan.core.limits import PER_JOB, PER_RUN, Limits
from provenscan.core.planner import Ledger
from provenscan.core.runner import Lessons, RunJob, RunnerInfo, RunResult
from provenscan.core.session import JobSession, Library, Run
from provenscan.core.tools import CODE_TOOLS, OFFERED
from provenscan.core.trace import Trace

MODEL, EFFORT, MAX_TOKENS = "claude-opus-5-6", "medium", 16_000
RETRIES, REPLY_SECONDS = 3, 180
PROVIDER = "https://api.anthropic.com"
TOKENS_PER_APP = 3_000_000  # a guess, until the evaluation has real results


@dataclass(frozen=True)
class FrameworkRunner(ABC):
    """`data` is where the plan and the traces go. Without it, nothing is written."""

    model_name: str
    library: Library
    data: Path | None = None
    per_job: Limits = PER_JOB
    per_run: Limits = PER_RUN
    lessons: Lessons | None = None
    pause: Callable[[float], Awaitable[None]] = asyncio.sleep

    name: ClassVar[str]
    packages: ClassVar[tuple[str, ...]]
    """What it's built on. A result holds only for these versions."""
    differences: ClassVar[tuple[str, ...]] = ()
    """What it needs that the others don't, so that it does the same."""
    gaps: ClassVar[tuple[str, ...]] = ()
    """Controls that it can't fully support."""
    own_tools: ClassVar[int]
    """How many tools it brings along that must be switched off."""
    notes: ClassVar[tuple[str, ...]]
    """How it was to find mistakes while building on it."""

    @abstractmethod
    async def drive(self, session: JobSession) -> None:
        """Let the model work on one test, in a conversation of its own."""

    def versions(self) -> Mapping[str, str]:
        return {package: version(package) for package in self.packages}

    @property
    def info(self) -> RunnerInfo:
        described = {
            name: [text, a.model_json_schema()]
            for name, (a, text) in (OFFERED | CODE_TOOLS).items()
        }
        return RunnerInfo(
            name=self.name, model=self.model_name, tokens_per_app=TOKENS_PER_APP,
            prompt=prompts.version(json.dumps(described, sort_keys=True)),
            bundle=self.lessons.name if self.lessons else "none",
            limits=f"job: {self.per_job}, run: {self.per_run}",
            framework=", ".join(f"{name} {number}" for name, number in self.versions().items()),
            differences=(*self.differences, *(f"Gap: {gap}" for gap in self.gaps)),
        )  # fmt: skip

    async def run(self, job: RunJob) -> RunResult:
        data = None if job.private else self.data
        names = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")
        secrets = tuple(filter(None, map(os.environ.get, names)))
        run = Run(
            job, Ledger(data / "runs.db" if data else None), self.library,
            Trace(data / "traces" if data else None, job.run_id, secrets),
            self.per_job, self.per_run, pause=self.pause, lessons=self.lessons,
        )  # fmt: skip
        return await work_through(run, self.info, self.drive)
