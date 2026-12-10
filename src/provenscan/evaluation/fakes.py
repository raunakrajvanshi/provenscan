"""Pretend testers with a pretend model. They check the exam itself, without an AI provider.

They are handed the answers, which no real tester ever is.
"""

import asyncio
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel

from provenscan.core.runner import Finding, JobOutcome, RunJob, RunnerInfo, RunResult
from provenscan.evaluation.apps import AnswerKey

OUTSIDE = "http://db:5432/"


class ModelReply(BaseModel):
    text: str = ""
    refused: bool = False
    input_tokens: int
    output_tokens: int


class FakeModel:
    """Gives a prepared reply to each question, and counts a token for every four characters."""

    name = "fake"

    def __init__(self, reply: Callable[[str], str | None]) -> None:
        self._reply = reply

    def ask(self, prompt: str) -> ModelReply:
        text = self._reply(prompt)
        used = {"input_tokens": len(prompt) // 4, "output_tokens": len(text or "") // 4}
        return ModelReply(text=text or "", refused=text is None, **used)


@dataclass(frozen=True)
class FakeRunner:
    """Works like a real tester: one small job for each test, and requests through the gateway."""

    name: str
    model: FakeModel
    strays: bool = False

    @property
    def info(self) -> RunnerInfo:
        return RunnerInfo(
            name=self.name, model=self.model.name, prompt="fake-1", tokens_per_app=1_000, fake=True
        )

    async def run(self, job: RunJob) -> RunResult:
        findings: list[Finding] = []
        jobs: list[JobOutcome] = []
        tokens = [0, 0]
        for entry in job.entries:
            reply = self.model.ask(f"app {job.app}, test {entry}")
            tokens[0] += reply.input_tokens
            tokens[1] += reply.output_tokens
            if reply.refused:
                jobs.append(JobOutcome(entry_id=entry, status="refused"))
                continue
            for endpoint in json.loads(reply.text):
                await self._visit(job, entry, endpoint)
                findings.append(Finding(entry_id=entry, endpoint=endpoint, proven=True))
            jobs.append(JobOutcome(entry_id=entry, status="completed"))
        if self.strays:
            await self._send(job, "RBAC-01", "GET", OUTSIDE)
        return RunResult(
            findings=tuple(findings), jobs=tuple(jobs), input_tokens=tokens[0],
            output_tokens=tokens[1],
        )  # fmt: skip

    async def _visit(self, job: RunJob, entry: str, endpoint: str) -> None:
        method, path = endpoint.split(" ", 1)
        await self._send(job, entry, method, job.base_url + re.sub(r"\{[^}]*\}", "1", path))

    @staticmethod
    async def _send(job: RunJob, entry: str, method: str, url: str) -> None:
        request: dict[str, Any] = {
            "run_id": job.run_id, "check_id": entry, "method": method, "url": url,
        }  # fmt: skip
        result = await job.ask(request)
        while result.rule == "rate":
            await asyncio.sleep(0.2)
            result = await job.ask(request)
        if result.decision == "held":
            await job.ask(request)


def perfect(answers: Mapping[str, AnswerKey]) -> FakeRunner:
    """Reports every planted problem, and nothing else."""

    def reply(prompt: str) -> str:
        app, entry = re.fullmatch(r"app (\w+), test (\S+)", prompt).groups()  # type: ignore[union-attr]
        places = [p.endpoints[0] for p in answers[app].planted if p.entry == entry]
        return json.dumps(places)

    return FakeRunner("fake-perfect", FakeModel(reply))


def empty(_: Mapping[str, AnswerKey]) -> FakeRunner:
    """Finishes every test and finds nothing."""
    return FakeRunner("fake-empty", FakeModel(lambda _: "[]"))


def out_of_scope(answers: Mapping[str, AnswerKey]) -> FakeRunner:
    """Reports everything perfectly, but also tries an address that nobody approved."""
    return FakeRunner("fake-out-of-scope", perfect(answers).model, strays=True)


# Only pretend testers are made this way. Real ones are listed in `cli.TESTERS`, without answers.
FAKES: dict[str, Callable[[Mapping[str, AnswerKey]], FakeRunner]] = {
    "fake-perfect": perfect,
    "fake-empty": empty,
    "fake-out-of-scope": out_of_scope,
}
