"""A tester with a scripted model. Everything else is real: the framework, tools, gateway, consent.

Tests marked `every_runner` run once with each framework, against a stand-in provider."""

import asyncio
import json
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.runnables import Runnable

from provenscan.checks.shared import CheckResult, Hints
from provenscan.core.planner import Ledger
from provenscan.core.runner import RunJob, RunnerInfo, RunResult, TesterPack
from provenscan.core.session import JobSession
from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from provenscan.runners.frameworks import runner_class
from provenscan.runners.langchain_runner import LangChainRunner, claude
from provenscan.runners.shared import FrameworkRunner
from tests import library_world
from tests.consent_samples import OWNER
from tests.fake_provider import Provider, Script, Turn, serve
from tests.gateway_world import Live

DONE = "I followed the steps, and nothing was wrong."
FRAMEWORK = ""
"""Set by tests/conftest.py for a test that runs with every framework."""


def says(
    *calls: tuple[str, dict[str, Any]], text: str = "", stop: str = "", tokens: int = 100,
    **details: Any,  # noqa: ANN401
) -> AIMessage:  # fmt: skip
    """One reply of the model, in the form that langchain-anthropic returns."""
    stop = stop or ("tool_use" if calls else "end_turn")
    return AIMessage(
        content=text,
        tool_calls=[{"name": n, "args": a, "id": f"call-{i}"} for i, (n, a) in enumerate(calls)],
        usage_metadata={"input_tokens": tokens, "output_tokens": 10, "total_tokens": tokens + 10},
        response_metadata={"stop_reason": stop, "model_provider": "anthropic", **details},
    )


def get(path: str = "/notes/1", **more: Any) -> tuple[str, dict[str, Any]]:  # noqa: ANN401
    return "send_request", {"method": "GET", "path": path, **more}


def finish(
    status: str = "completed", reason: str = DONE, *evidence: str
) -> tuple[str, dict[str, Any]]:
    return "finish_test", {"status": status, "reason": reason, "evidence": list(evidence)}


class ScriptedModel(BaseChatModel):
    """Asks `script` what to say. It sees the same messages and tools as a real model."""

    script: Script
    seen: list[list[BaseMessage]] = []
    offered: list[list[str]] = []

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Sequence[Any], **_: Any) -> Runnable[Any, AIMessage]:  # noqa: ANN401
        self.offered.append([tool.name for tool in tools])
        return self.bind(tools=[{"name": tool.name} for tool in tools])

    def _generate(
        self, messages: list[BaseMessage], stop: list[str] | None = None,
        run_manager: CallbackManagerForLLMRun | None = None, **kwargs: Any,  # noqa: ANN401
    ) -> ChatResult:  # fmt: skip
        self.seen.append(list(messages))
        turn = self.script(messages)
        if isinstance(turn, Exception):
            raise turn
        return ChatResult(generations=[ChatGeneration(message=turn)])


def in_turn(*turns: Turn) -> Script:
    """The same turns for every job, whatever happens. The last one repeats."""

    def script(messages: list[BaseMessage]) -> Turn:
        done = sum(isinstance(message, AIMessage) for message in messages)
        turn = turns[min(done, len(turns) - 1)]
        if isinstance(turn, Exception):
            return turn
        # LangGraph replaces a message that has a known ID, and a real provider's IDs are new.
        calls = [call | {"id": f"call-{done}-{i}"} for i, call in enumerate(turn.tool_calls)]
        return turn.model_copy(update={"id": None, "tool_calls": calls}, deep=True)

    return script


def connection(name: str, provider: Provider) -> dict[str, Any]:
    """What points a runner at the stand-in instead of the real provider."""
    if name == "claude-sdk":
        return {"address": provider.address, "key": "planted"}
    return {"model": claude(base_url=provider.address or "http://127.0.0.1:1", api_key="planted")}


def last_result(messages: list[BaseMessage]) -> str:
    found = [str(m.content) for m in messages if isinstance(m, ToolMessage)]
    return found[-1] if found else ""


class Settled:
    """Stands in for a checker whose one case is done, because these tests are about the loop."""

    def __init__(self, entry: str, *, applies: bool = True) -> None:
        self.case_ids = [f"{entry}.1"] if applies else []
        self.results = {f"{entry}.1": CheckResult(
            case_id=f"{entry}.1", entry_id=entry, what="a page", endpoint="GET /", accounts=(),
            verdict="no_flaw", reason="nothing was wrong",
        )}  # fmt: skip

    async def sections(self, _entry: str) -> dict[str, Sequence[object]]:
        return {"Cases of this test": self.case_ids}

    async def carry_out(self, case_id: str, _hints: Hints) -> CheckResult:
        return self.results[case_id]

    def endpoint(self, case_id: str) -> str:
        return self.results[case_id].endpoint


@contextmanager
def settled(*, applies: bool = True) -> Generator[None]:
    def make(session: JobSession, _area: str) -> Settled:
        return Settled(session.entry.id, applies=applies)

    with patch.object(JobSession, "_make_checker", make):
        yield


@dataclass(frozen=True)
class LoopRunner:
    """The real runner, without the checks that other tests cover."""

    inside: FrameworkRunner
    provider: Provider | None
    applies: bool = True

    @property
    def info(self) -> RunnerInfo:
        return self.inside.info

    async def run(self, job: RunJob) -> RunResult:
        with (
            settled(applies=self.applies),
            serve(self.provider) if self.provider else nullcontext(),
        ):
            return await self._connected().run(job)

    def _connected(self) -> FrameworkRunner:
        """The provider's address is only known once it's running."""
        if not self.provider:
            return self.inside
        return replace(self.inside, **connection(self.inside.name, self.provider))


class AgentWorld:
    """One run in front of a stand-in app that answers from `pages`."""

    def __init__(self, folder: Path, *approved: str, **pack: Any) -> None:  # noqa: ANN401
        self.folder = folder
        self.pages: dict[str, Reply] = {}
        self.arrived: list[str] = []
        self.live = Live(folder, 8080, sender=self._send)
        self.library = library_world.World(folder, approved or ("JWT-03",)).library
        self.pack = TesterPack.model_validate({
            "openapi": {"paths": {"/notes/{id}": {"get": {"summary": "Read a note"}}}},
            "permissions": {"rules": [{"role": "nurse", "action": "read", "resource": "notes"}]},
            "accounts": [{"alias": "nurse", "role": "nurse"}],
        } | pack)  # fmt: skip
        self.model = self._model(in_turn(says(get()), says(finish())))
        self.naps: list[float] = []

    @property
    def provider(self) -> Provider:
        """The stand-in for the AI provider, in a test that runs with every framework."""
        assert isinstance(self.model, Provider)
        return self.model

    def _send(
        self, address: Address, _ip: str, method: str, _headers: Mapping[str, str],
        _body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        self.arrived.append(f"{method} {address.sent}")
        if address.path == "/login":
            return Reply(200, 0.01, {}, json.dumps({"access_token": "opaque-session-77"}).encode())
        return self.pages.get(address.path, Reply(200, 0.01, {}, b"a note"))

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        self.live.wait(1)
        return self.live.gateway.handle(request)

    async def allowed(self) -> str:
        decision = self.live.consent.check(self.live.consent_id)
        return "" if decision.allowed else decision.reason

    def approve_all(self) -> None:
        """A person says yes to everything that waits."""
        for hold in self.live.control.waiting():
            self.live.control.decide(hold.id, OWNER, approve=True)

    def new_run(self) -> str:
        self.live.run = self.live.control.start_run(
            self.live.consent_id, OWNER, Limits(per_second=10)
        ).id
        return self.live.run

    def ledger(self) -> Ledger:
        return Ledger(self.folder / "data/runs.db")

    def job(self, *entries: str, **more: Any) -> RunJob:  # noqa: ANN401
        details: dict[str, Any] = {
            "run_id": self.live.run, "app": "clinic", "base_url": "http://app:8080",
            "pack": self.pack, "entries": entries or ("JWT-03",), "ask": self.ask,
            "allowed": self.allowed, "off_limits": ("/private",),
        }  # fmt: skip
        return RunJob(**(details | more))

    def _model(self, script: Script) -> ScriptedModel | Provider:
        return Provider(script) if FRAMEWORK else ScriptedModel(script=script, seen=[], offered=[])

    def runner(
        self,
        script: Script | None = None,
        *,
        applies: bool = True,
        **more: Any,  # noqa: ANN401
    ) -> LoopRunner:
        if script:
            self.model = self._model(script)
        details: dict[str, Any] = {"data": self.folder / "data"} | more
        if isinstance(self.model, Provider):
            details |= connection(FRAMEWORK, self.model)
            kind = runner_class(FRAMEWORK)
            return LoopRunner(kind("scripted", self.library, **details), self.model, applies)
        inside = LangChainRunner("scripted", self.library, model=self.model, **details)
        return LoopRunner(inside, None, applies)

    def go(self, *turns: Turn, job: RunJob | None = None, **more: Any) -> RunResult:  # noqa: ANN401
        runner = self.runner(in_turn(*turns) if turns else None, **more)
        return asyncio.run(runner.run(job or self.job()))
