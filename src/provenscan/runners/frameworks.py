"""The three testers by name. A framework is only loaded if it's asked for."""

from pathlib import Path
from typing import Any

from provenscan.core.runner import Lessons
from provenscan.runners.shared import EFFORT, MODEL, FrameworkRunner

NAMES = ("langchain", "deepagents", "claude-sdk")


def runner_class(name: str) -> type[FrameworkRunner]:
    match name:
        case "langchain":
            from provenscan.runners.langchain_runner import LangChainRunner

            return LangChainRunner
        case "deepagents":
            from provenscan.runners.deepagents_runner import DeepAgentsRunner

            return DeepAgentsRunner
        case "claude-sdk":
            from provenscan.runners.claude_sdk_runner import ClaudeSdkRunner

            return ClaudeSdkRunner
        case _:
            raise ValueError(f"there is no runner called {name}. These exist: {', '.join(NAMES)}")


def open_runner(
    name: str, library: Path, search: Path, data: Path, lessons: Lessons | None = None
) -> FrameworkRunner:
    """With the real model. All three get the same one, with the same settings."""
    from provenscan.library.search import open_library

    kind, found = runner_class(name), open_library(library, search)
    more: dict[str, Any] = {}
    if name != "claude-sdk":
        from provenscan.runners.langchain_runner import claude

        more = {"model": claude()}
    return kind(f"{MODEL}, {EFFORT}", found, data, lessons=lessons, **more)
