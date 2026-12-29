"""The third tester: the Claude Agent SDK, cut off from this computer's own Claude Code.

The SDK starts Claude Code, a program of its own with tools, settings, history and a sign-in.
A test must have none of these. It gets an empty folder, only the environment that it needs, and
our tools through a server inside this process."""

import asyncio
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from typing import Any, ClassVar, cast

from claude_agent_sdk import (
    ClaudeAgentOptions,
    ClaudeSDKClient,
    HookMatcher,
    McpSdkServerConfig,
    ResultMessage,
    StreamEvent,
    SystemMessage,
)
from claude_agent_sdk._cli_version import __cli_version__
from mcp.server.lowlevel import Server
from mcp.types import TextContent
from mcp.types import Tool as Offer

from provenscan.core.session import JobSession
from provenscan.runners.shared import (
    EFFORT,
    MAX_TOKENS,
    MODEL,
    PROVIDER,
    REPLY_SECONDS,
    RETRIES,
    FrameworkRunner,
)

SERVER = "provenscan"
PREFIX = f"mcp__{SERVER}__"
SIGN_IN = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE")
# The rest of our environment could change the address, the model or the settings.
KEPT = ("PATH", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", *SIGN_IN)
SWITCHES = {
    # Our rules. By itself, Claude Code asks again after a refusal, and then another model.
    "CLAUDE_CODE_DISABLE_REFUSAL_RETRY": "1",
    "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1",
    "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK": "1",
    "CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK": "1",
    "DISABLE_COMPACT": "1",
    "ENABLE_TOOL_SEARCH": "false",
    "CLAUDE_CODE_DISABLE_BACKGROUND_TASKS": "1",
    # Nothing from this computer.
    "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
    "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1",
    "CLAUDE_CODE_DISABLE_ATTACHMENTS": "1",
    "CLAUDE_CODE_DISABLE_BUNDLED_SKILLS": "1",
    "CLAUDE_CODE_ATTRIBUTION_HEADER": "0",
    # Nothing to anybody but the provider, and no history on the disk.
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "DISABLE_UPDATES": "1",
    "CLAUDE_CODE_DISABLE_TERMINAL_TITLE": "1",
    "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
    # The same settings as the other runners have.
    "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(MAX_TOKENS),
    "CLAUDE_CODE_MAX_RETRIES": str(RETRIES),
    "API_TIMEOUT_MS": str(REPLY_SECONDS * 1000),
}
HOOK_SECONDS = 60
Answer = dict[str, Any]


class ClaudeCodeFault(Exception):
    """Claude Code ended with an error. The message says which one."""


def environment(address: str, folder: str, ours: Mapping[str, str]) -> dict[str, str]:
    """The SDK adds this to our own environment, so everything else must be emptied here."""
    return {
        **{name: "" for name in ours if name not in KEPT},
        **SWITCHES, "ANTHROPIC_BASE_URL": address,
        # It also writes logs into the home folder, so it gets one that is deleted afterwards. Only
        # the sign-in for the provider is still found where it is.
        "HOME": folder, "CLAUDE_CONFIG_DIR": f"{folder}/settings",
        "ANTHROPIC_CONFIG_DIR": ours.get("ANTHROPIC_CONFIG_DIR")
        or str(Path(ours.get("HOME", folder)) / ".config/anthropic"),
    }  # fmt: skip


def _ours(name: str) -> str:
    """Our own name of a tool. One that isn't from our server never gets one of ours."""
    return name.removeprefix(PREFIX) if name.startswith(PREFIX) else f"{name} (Claude Code's own)"


class _Watch:
    """Applies our limits before each call to the model, and records each call after it."""

    def __init__(self, session: JobSession) -> None:
        self._session = session
        self._names = {PREFIX + tool.name for tool in session.tools}
        self._may_ask, self._since = True, monotonic()
        self._input: int | None = None
        self._text = ""
        self._asked, self._whole = set[str](), set[str]()
        self._news = asyncio.Condition()

    async def see(self, message: object) -> bool:
        """Read one message of Claude Code. Without a yes, everything stops at once."""
        match message:
            case SystemMessage(subtype="init", data=data):
                return self._session.check_tools(map(_ours, data.get("tools", ())))
            case StreamEvent(event=event):
                await self._event(event)
                over = self._session.over
                return not over or over.status == "completed"
            case ResultMessage(is_error=True) if not self._session.over:
                raise ClaudeCodeFault(message.result or message.subtype)
            case _:
                return True

    async def _event(self, event: Answer) -> None:
        match event["type"]:
            case "message_start":
                if not self._may_ask:
                    self._session.give_up("Claude Code asked the model without checking our limits")
                self._may_ask, self._text = False, ""
                reply: Answer = event["message"]
                if not str(reply.get("model")).startswith(MODEL):
                    self._session.give_up(f"another model answered: {reply.get('model')}")
                used: dict[str, int | None] = reply.get("usage") or {}
                read = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
                self._input = sum(used.get(name) or 0 for name in read) if used else None
            case "content_block_start" if event["content_block"]["type"] == "tool_use":
                self._asked.add(event["content_block"]["id"])
            case "content_block_delta" if event["delta"]["type"] == "text_delta":
                self._text += event["delta"]["text"]
            case "message_delta":
                stop: Answer = event["delta"]
                counts: Answer = event.get("usage") or {}
                why: Answer = stop.get("stop_details") or {}
                self._session.thought(
                    input_tokens=self._input,
                    output_tokens=counts.get("output_tokens"),
                    seconds=monotonic() - self._since, stop=stop.get("stop_reason") or "",
                    text=self._text,
                )  # fmt: skip
                if stop.get("stop_reason") == "refusal":
                    self._session.refuse(why.get("category") or "")
                async with self._news:
                    self._whole |= self._asked
                    self._news.notify_all()
            case _:
                pass

    async def before_tool(self, call: Answer, identity: str | None, _: object) -> Answer:
        """Claude Code starts a tool while the reply is still arriving. Wait for its end, because
        a reply that was cut off or refused mustn't do anything."""
        try:
            async with asyncio.timeout(HOOK_SECONDS), self._news:
                await self._news.wait_for(lambda: identity in self._whole)
        except TimeoutError:
            return _deny("the reply never ended")
        if call["tool_name"] not in self._names:
            return _deny("this isn't one of the agreed tools")
        return {}

    async def after_tools(self, batch: Answer, _identity: str | None, _: object) -> Answer:
        """Once after all tools of a reply, and before the model is asked again."""
        for call in batch.get("tool_calls", ()):
            if call["tool_name"] not in self._names:  # Claude Code answered this one by itself
                await self._session.call(call["tool_name"].removeprefix(PREFIX), call["tool_input"])
        self._may_ask, self._since = self._session.may_think(), monotonic()
        return {} if self._may_ask else {"continue_": False, "stopReason": "The test is over."}


def _end(client: ClaudeSDKClient) -> None:
    """Stop the program now. The SDK would first give it some seconds to end by itself, and in
    this time it goes on asking the model."""
    process: Any = cast(Any, client)._transport._process
    if process and process.returncode is None:
        process.kill()


def _deny(why: str) -> Answer:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": why,
    }}  # fmt: skip


def _serve(session: JobSession) -> McpSdkServerConfig:
    """Our tools. The SDK's own helper would answer wrong arguments itself, and `core` wouldn't
    know. So this server checks nothing, and `core` checks everything, as in the other runners."""
    server: Server[Any, Any] = Server(SERVER, version="1")

    async def offered() -> list[Offer]:
        return [
            Offer(name=tool.name, description=tool.description, inputSchema=tool.schema)
            for tool in session.tools
        ]

    async def call(name: str, arguments: Answer) -> list[TextContent]:
        return [TextContent(type="text", text=await session.call(name, arguments))]

    server.list_tools()(offered)  # pyright: ignore[reportUnknownMemberType]
    server.call_tool(validate_input=False)(call)
    return McpSdkServerConfig(type="sdk", name=SERVER, instance=server)


@dataclass(frozen=True)
class ClaudeSdkRunner(FrameworkRunner):
    address: str = field(default=PROVIDER, kw_only=True)
    """Only a test on this computer changes this."""
    key: str = field(default="", kw_only=True, repr=False)

    name: ClassVar[str] = "claude-sdk"
    packages: ClassVar[tuple[str, ...]] = ("claude-agent-sdk", "mcp")
    differences: ClassVar[tuple[str, ...]] = (
        f"The model sees our tools as {PREFIX}send_request and so on",
        "Claude Code puts one sentence before our prompt, and a note about the computer (system, "
        "an empty folder, the date) after the task. Neither can be switched off",
        "It asks the provider for short progress notes, and sends a random installation number",
        "By itself, it asks again after a refusal and then asks another model. Both are off, as "
        "are its summaries of long conversations",
    )
    gaps: ClassVar[tuple[str, ...]] = (
        "The switch that stops it from asking again after a refusal isn't documented. Without it, "
        "one more question could be on its way before we end the program",
        "The hook that checks our limits before each question is documented for TypeScript only, "
        "but it works in Python. If it ever stops, the next question ends the test",
        "It says which tools the model has only once the first question is on its way. Nothing "
        "can use a tool before that check",
        "Settings that a company manages for the whole computer still apply. The SDK can't leave "
        "them out",
    )  # fmt: skip
    own_tools: ClassVar[int] = 21  # what this version offers the model by default
    notes: ClassVar[tuple[str, ...]] = (
        "Its loop runs in another program, so a mistake there has no traceback, only a message",
        "Only the stand-in provider showed what it really does. It asked again after a refusal, "
        "and it went on asking for seconds after we had left, so we end the program ourselves",
        "It wrote logs into the user's own library folder, until it got a home of its own",
    )

    def versions(self) -> Mapping[str, str]:
        return {**super().versions(), "Claude Code": __cli_version__}

    def options(self, session: JobSession, watch: _Watch, folder: str) -> ClaudeAgentOptions:
        env = environment(self.address, folder, os.environ)
        if self.key:
            env |= {**dict.fromkeys(SIGN_IN, ""), "ANTHROPIC_API_KEY": self.key}
        hooks: Any = {
            "PreToolUse": [HookMatcher(hooks=[cast(Any, watch.before_tool)], timeout=HOOK_SECONDS)],
            "PostToolBatch": [HookMatcher(hooks=[cast(Any, watch.after_tools)])],
        }
        return ClaudeAgentOptions(
            model=MODEL, effort=EFFORT, thinking={"type": "adaptive"},
            system_prompt=session.instructions, verbatim_prompts=True,
            # No tool of its own, and ours by name. Anything else is refused without a question.
            tools=[], allowed_tools=[PREFIX + tool.name for tool in session.tools],
            permission_mode="dontAsk", mcp_servers={SERVER: _serve(session)},
            strict_mcp_config=True, hooks=hooks,
            # Nobody's settings, skills, plugins or helpers.
            setting_sources=[], skills=[], plugins=[], agents=None,
            cwd=folder, env=env, include_partial_messages=True,
            # Our own limits come first. This only helps if they were never asked.
            max_turns=self.per_job.model_calls + self.per_job.tool_calls,
            stderr=lambda _: None,
        )  # fmt: skip

    async def drive(self, session: JobSession) -> None:
        if not session.may_think():
            return
        watch = _Watch(session)
        with tempfile.TemporaryDirectory(prefix="provenscan-sdk-", ignore_cleanup_errors=True) as f:
            async with ClaudeSDKClient(self.options(session, watch, f)) as client:
                try:
                    await client.query(session.task)
                    async for message in client.receive_response():
                        if not await watch.see(message):
                            return
                finally:  # also if the time is up or somebody stops the run
                    _end(client)
