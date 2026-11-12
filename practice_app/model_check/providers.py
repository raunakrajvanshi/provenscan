"""Ways to reach a model. Each returns the reply text, or raises Refused or ProviderError."""

import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any

Provider = Callable[[str, str, str], str]  # (model, system, prompt) -> reply


class RefusedError(Exception):
    """The model or its safety checks declined the request."""


class ProviderError(Exception):
    """The request never got a usable answer, for example because sign-in failed."""


def anthropic_api(model: str, system: str, prompt: str) -> str:
    """Claude API. Fallback models stay off, because a hidden switch would spoil the check."""
    import anthropic

    try:
        reply = anthropic.Anthropic().messages.create(
            model=model, max_tokens=16_000, system=system, output_config={"effort": "medium"},
            messages=[{"role": "user", "content": prompt}],
        )  # fmt: skip
    except anthropic.AnthropicError as error:
        raise ProviderError(str(error)) from error
    if reply.stop_reason == "refusal":
        raise RefusedError("stopped by the provider's safety checks")
    return "".join(block.text for block in reply.content if block.type == "text")


def claude_code(model: str, system: str, prompt: str) -> str:
    """The signed-in Claude Code CLI, with no tools, settings or connectors."""
    command = [
        "claude", "--print", "--model", model, "--system-prompt", system, "--tools", "",
        "--setting-sources", "", "--strict-mcp-config", "--no-session-persistence",
        "--output-format", "json",
    ]  # fmt: skip
    env = {k: v for k, v in os.environ.items() if not k.startswith("CLAUDECODE")}
    with tempfile.TemporaryDirectory() as folder:
        try:
            done = subprocess.run(
                command, input=prompt, capture_output=True, text=True, timeout=180, cwd=folder,
                env=env, check=False,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ProviderError(str(error)) from error
    try:
        result: dict[str, Any] = json.loads(done.stdout)
    except json.JSONDecodeError as error:
        raise ProviderError((done.stderr or done.stdout)[:300]) from error
    if result.get("stop_reason") == "refusal":
        raise RefusedError("stopped by the provider's safety checks")
    if result.get("is_error"):
        raise ProviderError(str(result.get("result"))[:300])
    used = sorted(result.get("modelUsage", {}))
    if not any(name.startswith(model) for name in used):
        raise ProviderError(f"asked for {model} but {used} answered")
    return str(result["result"])


PROVIDERS: dict[str, Provider] = {"api": anthropic_api, "claude-code": claude_code}
