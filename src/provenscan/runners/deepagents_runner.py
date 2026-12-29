"""The second tester: Deep Agents, with everything taken away that it brings along.

It's made for long tasks with files, a to-do list and helpers. A test must have none of these,
so what is left is LangChain's loop."""

from dataclasses import dataclass, field
from typing import ClassVar

from deepagents import (
    FilesystemPermission,
    GeneralPurposeSubagentProfile,
    HarnessProfile,
    create_deep_agent,  # pyright: ignore[reportUnknownVariableType]
    register_harness_profile,
)
from deepagents.backends import StateBackend
from langchain.agents.middleware import ModelRefusalMiddleware
from langchain_core.language_models import BaseChatModel

from provenscan.core.session import JobSession
from provenscan.runners.langchain_runner import Watch, converse, wrap
from provenscan.runners.shared import MODEL, FrameworkRunner

OWN_TOOLS = frozenset({
    "write_todos", "ls", "read_file", "write_file", "edit_file", "glob", "grep", "execute", "task",
})  # fmt: skip
# Its tools can only be left out through a profile, which Deep Agents finds by the model's name.
# With another model nothing is left out, and then the check of the tools stops the run.
register_harness_profile(f"anthropic:{MODEL}", HarnessProfile(
    base_system_prompt="",
    excluded_tools=OWN_TOOLS,
    # A summary would replace what the model has seen, and a to-do list has a tool of its own.
    excluded_middleware=frozenset({"SummarizationMiddleware", "TodoListMiddleware"}),
    general_purpose_subagent=GeneralPurposeSubagentProfile(enabled=False),
))  # fmt: skip


@dataclass(frozen=True)
class DeepAgentsRunner(FrameworkRunner):
    model: BaseChatModel = field(kw_only=True)

    name: ClassVar[str] = "deepagents"
    packages: ClassVar[tuple[str, ...]] = (
        "deepagents", "langchain", "langgraph", "langchain-anthropic",
    )  # fmt: skip
    differences: ClassVar[tuple[str, ...]] = (
        "Its nine own tools (files, shell, to-do list, helpers) are hidden by a profile, and "
        "refused if the model still calls one",
        "Its own prompt says that the AI has a file system. Our prompt replaces it before each "
        "call",
        "Its summary of long conversations is off, as it is elsewhere",
    )
    own_tools: ClassVar[int] = len(OWN_TOOLS)
    notes: ClassVar[tuple[str, ...]] = (
        "As with LangChain, but with more layers between our code and a mistake",
        "Only the finished requests show what it added. A hidden tool still worked if the model "
        "guessed its name, and its prompt still spoke of a file system",
        "Newer versions can't be installed beside our code scanner, because the two need different "
        "versions of the package wcmatch. So this is 0.6.8, although 0.7.56 is out",
    )

    async def drive(self, session: JobSession) -> None:
        agent = create_deep_agent(
            self.model,
            [wrap(session, tool) for tool in session.tools],
            system_prompt=session.instructions,
            middleware=[Watch(session), ModelRefusalMiddleware()],
            subagents=[],
            # Files would only be kept in memory, and even there nothing may be read or written.
            backend=StateBackend(),
            permissions=[
                FilesystemPermission(operations=["read", "write"], paths=["/**"], mode="deny")
            ],
        )
        await converse(agent, session)
