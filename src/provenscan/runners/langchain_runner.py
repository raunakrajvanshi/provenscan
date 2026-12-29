"""The first tester: LangChain's agent loop around the shared parts in `core`."""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from time import monotonic
from typing import Any, ClassVar, override

from langchain.agents import create_agent  # pyright: ignore[reportUnknownVariableType]
from langchain.agents.middleware import AgentMiddleware, ModelRefusalMiddleware
from langchain.agents.middleware.types import (
    AgentState,
    ModelRequest,
    ModelResponse,
    ToolCallRequest,
    hook_config,
)
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.exceptions import ModelRefusalError
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, SystemMessage, ToolMessage
from langchain_core.tools import StructuredTool
from langsmith import tracing_context  # pyright: ignore[reportUnknownVariableType]

from provenscan.core.session import JobSession
from provenscan.core.tools import Tool
from provenscan.runners.shared import (
    EFFORT,
    MAX_TOKENS,
    MODEL,
    PROVIDER,
    REPLY_SECONDS,
    RETRIES,
    FrameworkRunner,
)


class WrongTools(Exception):
    """The model would have been offered other tools than the agreed ones."""


class _AtTheDoor(BaseCallbackHandler):
    """Reads the tools from each finished request, just before it goes to the model.

    By then nothing can add one. What the agent was built with doesn't say that."""

    raise_error = True  # otherwise LangChain only logs the problem and sends the request

    def __init__(self, session: JobSession) -> None:
        self._session = session

    @override
    def on_chat_model_start(
        self, serialized: dict[str, Any], messages: list[list[BaseMessage]], **more: Any
    ) -> None:
        offered: Sequence[dict[str, Any]] = more.get("invocation_params", {}).get("tools") or ()
        names = [str(t.get("name") or t.get("function", {}).get("name")) for t in offered]
        if not self._session.check_tools(names):
            raise WrongTools


class Watch(AgentMiddleware[AgentState[Any], None, Any]):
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
        # A framework may have added words of its own, for example about tools that aren't there.
        request = request.override(system_message=SystemMessage(self._session.instructions))
        started = monotonic()
        try:
            response = await handler(request)
        except ModelRefusalError as error:
            self._record(error.raw_message, monotonic() - started)
            self._session.refuse(_category(error.raw_message))
            raise
        self._record(response.result[-1], monotonic() - started)
        return response

    async def awrap_tool_call(
        self, request: ToolCallRequest, handler: Callable[[ToolCallRequest], Awaitable[Any]]
    ) -> Any:  # noqa: ANN401
        """A hidden tool still works if the model guesses its name, so only ours get through."""
        call = request.tool_call
        if any(tool.name == call["name"] for tool in self._session.tools):
            return await handler(request)
        told = await self._session.call(call["name"], call["args"])
        return ToolMessage(told, tool_call_id=call["id"], name=call["name"])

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


def wrap(session: JobSession, tool: Tool) -> StructuredTool:
    async def call(**arguments: Any) -> str:  # noqa: ANN401
        return await session.call(tool.name, arguments)

    # With a plain schema, LangChain checks nothing itself. The checks are in `core`.
    return StructuredTool(
        name=tool.name, description=tool.description, args_schema=tool.schema, coroutine=call
    )


async def converse(agent: Any, session: JobSession) -> None:  # noqa: ANN401
    """Hand over the test, and let the agent work until it stops."""
    # LangSmith is an outside service. An environment variable alone would send it everything.
    with tracing_context(enabled=False):
        try:
            start = {"messages": [{"role": "user", "content": session.task}]}
            await agent.ainvoke(start, config={"callbacks": [_AtTheDoor(session)]})
        except (ModelRefusalError, WrongTools):
            return  # the session knows already


@dataclass(frozen=True)
class LangChainRunner(FrameworkRunner):
    model: BaseChatModel = field(kw_only=True)

    name: ClassVar[str] = "langchain"
    packages: ClassVar[tuple[str, ...]] = ("langchain", "langgraph", "langchain-anthropic")
    own_tools: ClassVar[int] = 0
    notes: ClassVar[tuple[str, ...]] = (
        "Everything runs in our own process, so a mistake has an ordinary traceback",
        "It fills gaps silently: a token count that the provider left out arrives as 0",
    )

    async def drive(self, session: JobSession) -> None:
        caching: list[AgentMiddleware[Any, Any, Any]] = []
        if self.model._llm_type == "anthropic-chat":  # pyright: ignore[reportPrivateUsage]
            from langchain_anthropic.middleware import AnthropicPromptCachingMiddleware

            caching = [AnthropicPromptCachingMiddleware()]
        agent = create_agent(
            self.model,
            [wrap(session, tool) for tool in session.tools],
            system_prompt=session.instructions,
            middleware=[Watch(session), *caching, ModelRefusalMiddleware()],
        )
        await converse(agent, session)


def claude(**more: Any) -> BaseChatModel:  # noqa: ANN401
    """The address is fixed here, because environment variables could point it elsewhere."""
    from langchain_anthropic import ChatAnthropic

    settings: dict[str, Any] = {
        "model": MODEL, "effort": EFFORT, "max_tokens": MAX_TOKENS, "base_url": PROVIDER,
        "timeout": REPLY_SECONDS, "max_retries": RETRIES,
    }  # fmt: skip
    return ChatAnthropic(**(settings | more))
