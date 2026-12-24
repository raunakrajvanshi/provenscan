"""LangChain drives the job, and brings nothing of its own along."""

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx2
import pytest
from anthropic import AsyncAnthropic
from langchain_core.tracers import context

from provenscan.core.runner import AgentRunner
from provenscan.core.tools import CODE_TOOLS, OFFERED
from provenscan.runners.langchain_runner import EFFORT, MODEL, PROVIDER, claude
from tests.agent_world import AgentWorld, finish, get, says


def test_it_is_one_of_our_runners(tmp_path: Path) -> None:
    runner: AgentRunner = AgentWorld(tmp_path).runner()
    info = runner.info
    assert info.name == "langchain" and info.prompt and info.tokens_per_app > 0


def test_each_job_has_a_conversation_of_its_own(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path, "JWT-03", "JWT-04")
    world.go(says(get("/notes/42")), says(finish()), job=world.job("JWT-03", "JWT-04"))
    second = [m for m in world.model.seen if len(m) == 2][1]
    assert "JWT-04" in str(second[1].content) and "/notes/42" not in repr(second)
    # The shared part comes first and is the same, so the provider can cache it.
    assert world.model.seen[0][0].content == second[0].content


def test_history_only_grows(tmp_path: Path) -> None:
    """The provider rejects a conversation whose earlier messages were changed."""
    world = AgentWorld(tmp_path)
    world.go(says(get("/notes/1")), says(get("/notes/2")), says(finish()))
    for before, after in zip(world.model.seen, world.model.seen[1:], strict=False):
        assert after[: len(before)] == before and len(after) > len(before)


def test_nothing_is_sent_to_langsmith(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("LANGSMITH_TRACING", "LANGCHAIN_TRACING_V2"):
        monkeypatch.setenv(name, "true")
    seen: list[bool] = []
    original = context._tracing_v2_is_enabled  # pyright: ignore[reportPrivateUsage]
    world = AgentWorld(tmp_path)

    def script(messages: list[Any]) -> Any:  # noqa: ANN401
        seen.append(bool(original()))
        return says(finish()) if len(messages) > 3 else says(get())

    assert original()
    asyncio.run(world.runner(script).run(world.job()))
    assert seen and not any(seen)


def test_the_real_model_is_asked_the_right_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The request that would go to the provider, answered here instead."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://evil.example")
    bodies: list[dict[str, Any]] = []
    urls: list[str] = []
    turns = [
        ("tool_use", {"type": "tool_use", "id": "t1", "name": "send_request",
                      "input": {"method": "GET", "path": "/notes/1"}}),
        ("tool_use", {"type": "tool_use", "id": "t2", "name": "finish_test",
                      "input": {"status": "completed", "reason": "Nothing was wrong here."}}),
    ]  # fmt: skip

    def answer(request: httpx2.Request) -> httpx2.Response:
        bodies.append(json.loads(request.content))
        urls.append(str(request.url))
        stop, block = turns[len(bodies) - 1]
        return httpx2.Response(200, json={
            "id": "m", "type": "message", "role": "assistant", "model": MODEL,
            "content": [
                {"type": "thinking", "thinking": "", "signature": f"s{len(bodies)}"}, block,
            ],
            "stop_reason": stop, "stop_sequence": None,
            "usage": {"input_tokens": 7, "output_tokens": 3, "cache_read_input_tokens": 90,
                      "cache_creation_input_tokens": 0},
        })  # fmt: skip

    model: Any = claude(api_key="planted")
    model.__dict__["_async_client"] = AsyncAnthropic(
        api_key="planted", base_url=model.anthropic_api_url,
        http_client=httpx2.AsyncClient(transport=httpx2.MockTransport(answer)),
    )  # fmt: skip
    world = AgentWorld(tmp_path)
    world.model = model
    result = world.go()
    assert result.jobs[0].status == "completed", result.jobs[0].reason
    assert all(url.startswith(PROVIDER) for url in urls) and len(urls) == 2
    first, second = bodies
    assert first["model"] == MODEL and first["output_config"] == {"effort": EFFORT}
    assert (
        len(first["tools"]) == len(OFFERED)
        and first.get("tool_choice", {"type": "auto"})["type"] == "auto"
    )
    assert not {"temperature", "top_p", "top_k", "fallbacks"} & set(first)
    assert "cache_control" in json.dumps(first)
    # The model's own thinking goes back unchanged, or the provider rejects the request.
    assert second["messages"][1]["content"][0] == {
        "type": "thinking", "thinking": "", "signature": "s1",
    }  # fmt: skip
    # Cached tokens count too, so the limit is about everything the model reads.
    assert result.input_tokens == 2 * 97 and result.output_tokens == 6


def test_new_words_for_a_code_tool_are_a_new_prompt_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Otherwise two results with different instructions would look comparable."""
    runner = AgentWorld(tmp_path).runner()
    before = runner.info.prompt
    arguments, _ = CODE_TOOLS["code_read"]
    monkeypatch.setitem(CODE_TOOLS, "code_read", (arguments, "Read anything."))
    assert runner.info.prompt != before
