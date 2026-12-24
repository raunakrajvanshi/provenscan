"""The first tester: LangChain's agent loop around the shared parts in `core`."""

import json
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from time import monotonic
from typing import Any

from langchain.agents import create_agent  # pyright: ignore[reportUnknownVariableType]
from langchain.agents.middleware import AgentMiddleware, ModelRefusalMiddleware
from langchain.agents.middleware.types import AgentState, ModelRequest, ModelResponse, hook_config
from langchain_core.exceptions import ModelRefusalError
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.tools import StructuredTool
from langsmith import tracing_context  # pyright: ignore[reportUnknownVariableType]

from provenscan.core import prompts
from provenscan.core.engine import work_through
from provenscan.core.limits import PER_JOB, PER_RUN, Limits
from provenscan.core.planner import Ledger
from provenscan.core.runner import Lessons, RunJob, RunnerInfo, RunResult
from provenscan.core.session import JobSession, Library, Run
from provenscan.core.tools import CODE_TOOLS, OFFERED, Tool
from provenscan.core.trace import Trace

MODEL, EFFORT, MAX_TOKENS = "claude-opus-5-6", "medium", 16_000
PROVIDER = "https://api.anthropic.com"
TOKENS_PER_APP = 3_000_000  # a guess, until the evaluation has real results


class _Watch(AgentMiddleware[AgentState[Any], None, Any]):
    """Applies our limits before each call to the model, and records each call after it.

    LangChain has limits of its own, but every framework must have the same ones."""

    def __init__(self, session: JobSession) -> None:
        super().__init__()
        self._session = session

    @hook_config(can_jump_to=["end"])
    async def abefore_model(self, state: AgentState[Any], runtime: object) -> dict[str, Any] | None:
        return None if self._session.may_think() else {"jump_to": "end"}

    async def awrap_model_call(
        self,
        request: ModelRequest[None],
        handler: Callable[[ModelRequest[None]], Awaitable[ModelResponse[Any]]],
    ) -> ModelResponse[Any]:
        started = monotonic()
        try:
            response = await handler(request)
        except ModelRefusalError as error:
            self._record(error.raw_message, monotonic() - started)
            self._session.refuse(_category(error.raw_message))
            raise
        self._record(response.result[-1], monotonic() - started)
        return response

    def _record(self, message: BaseMessage | None, seconds: float) -> None:
        used = message.usage_metadata if isinstance(message, AIMessage) else None
        self._session.thought(
            input_tokens=used["input_tokens"] if used else None,
            output_tokens=used["output_tokens"] if used else None,
            seconds=seconds,
            stop=str(message.response_metadata.get("stop_reason") or "") if message else "",
            text=str(message.text) if message else "",
        )


def _category(message: BaseMessage | None) -> str:
    details: Any = message.response_metadata.get("stop_details") if message else None
    return str(details.get("category") or "") if isinstance(details, dict) else ""  # pyright: ignore[reportUnknownMemberType, reportUnknownArgumentType]


def _wrap(session: JobSession, tool: Tool) -> StructuredTool:
    async def call(**arguments: Any) -> str:  # noqa: ANN401
        return await session.call(tool.name, arguments)

    # With a plain schema, LangChain checks nothing itself. The checks are in `core`.
    return StructuredTool(
        name=tool.name, description=tool.description, args_schema=tool.schema, coroutine=call
    )


async def drive(session: JobSession, model: BaseChatModel) -> None:
    """Let the model work on one test, in a conversation of its own."""
    caching: list[AgentMiddleware[Any, Any, Any]] = []
    if model._llm_type == "anthropic-chat":  # pyright: ignore[reportPrivateUsage]
        from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware

        caching = [AnthropicPromptCachingMiddleware()]
    agent = create_agent(
        model,
        [_wrap(session, tool) for tool in session.tools],
        system_prompt=session.instructions,
        middleware=[_Watch(session), *caching, ModelRefusalMiddleware()],
    )
    # LangSmith is an outside service. An environment variable alone would send it everything.
    with tracing_context(enabled=False):
        try:
            start: Any = {"messages": [{"role": "user", "content": session.task}]}
            await agent.ainvoke(start)  # pyright: ignore[reportUnknownMemberType]
        except ModelRefusalError:
            return  # recorded by _Watch


@dataclass(frozen=True)
class LangChainRunner:
    """`data` is where the plan and the traces go. Without it, nothing is written."""

    model: BaseChatModel
    model_name: str
    library: Library
    data: Path | None = None
    per_job: Limits = PER_JOB
    per_run: Limits = PER_RUN
    lessons: Lessons | None = None

    @property
    def info(self) -> RunnerInfo:
        described = {
            name: [text, a.model_json_schema()]
            for name, (a, text) in (OFFERED | CODE_TOOLS).items()
        }
        return RunnerInfo(
            name="langchain", model=self.model_name, tokens_per_app=TOKENS_PER_APP,
            prompt=prompts.version(json.dumps(described, sort_keys=True)),
            bundle=self.lessons.name if self.lessons else "none",
        )  # fmt: skip

    async def run(self, job: RunJob) -> RunResult:
        data = None if job.private else self.data
        secrets = tuple(filter(None, [os.environ.get("ANTHROPIC_API_KEY")]))
        run = Run(
            job, Ledger(data / "runs.db" if data else None), self.library,
            Trace(data / "traces" if data else None, job.run_id, secrets),
            self.per_job, self.per_run, lessons=self.lessons,
        )  # fmt: skip
        return await work_through(run, self.info, lambda session: drive(session, self.model))


def claude(**more: Any) -> BaseChatModel:  # noqa: ANN401
    """The address is fixed here, because environment variables could point it elsewhere."""
    from langchain_anthropic import ChatAnthropic

    settings: dict[str, Any] = {
        "model": MODEL, "effort": EFFORT, "max_tokens": MAX_TOKENS, "base_url": PROVIDER,
        "timeout": 180, "max_retries": 3,
    }  # fmt: skip
    return ChatAnthropic(**(settings | more))


def open_runner(
    library: Path, search: Path, data: Path, lessons: Lessons | None = None
) -> LangChainRunner:
    from provenscan.library.search import open_library

    found = open_library(library, search)
    return LangChainRunner(claude(), f"{MODEL}, {EFFORT}", found, data, lessons=lessons)
