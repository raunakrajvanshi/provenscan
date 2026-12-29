"""Every step is on record, and no secret is."""

import json
from pathlib import Path

import pytest

from provenscan.core.trace import Trace, read_trace
from provenscan.gateway.sender import Reply
from tests.agent_world import AgentWorld, finish, get, says

pytestmark = pytest.mark.every_runner

PASSWORD = "Lab-12 & <secret>"  # the test account's own, from tests/gateway_world.py
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJtYXlhIn0.c2lnbmF0dXJlLXRleHQ"
API_KEY = "sk-ant-api03-planted-Key_0123456789"
PLANTED = (PASSWORD, JWT, API_KEY, "maya@example.org", "opaque-session-77")


def test_every_step_is_recorded_under_the_run(tmp_path: Path) -> None:
    world = AgentWorld(tmp_path)
    world.go(says(get(), text="First, read a note."), says(get("//evil.example/")), says(finish()))
    steps = read_trace(tmp_path / "data/traces", world.live.run)
    assert [step["event"] for step in steps] == [
        "run started", "job started", "model call", "tool call", "model call", "tool call",
        "model call", "tool call", "job ended", "run ended",
    ]  # fmt: skip
    assert {step["run"] for step in steps} == {world.live.run}
    assert {step["test"] for step in steps[1:-1]} == {"JWT-03"}
    model, tool, refused = steps[2], steps[3], steps[5]
    assert (model["input_tokens"], model["output_tokens"], model["stop"]) == (100, 10, "tool_use")
    assert model["text"] == "First, read a note." and model["seconds"] >= 0
    assert tool["tool"] == "send_request" and tool["arguments"]["path"] == "/notes/1"
    assert tool["error"] is False and refused["error"] is True and tool["seconds"] >= 0
    assert steps[-2]["status"] == "completed" and "1 of 1" in steps[-1]["coverage"]
    assert steps[0]["tester"]["model"] == "scripted"


def test_planted_secrets_are_in_no_file_of_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a-key-with-an-unusual-form")
    world, planted = AgentWorld(tmp_path), " ".join((*PLANTED, "a-key-with-an-unusual-form"))
    world.pages["/notes/1"] = Reply(200, 0.01, {"x-token": JWT}, planted.encode())
    leaks = f"I saw {JWT} and {API_KEY} and a-key-with-an-unusual-form"
    world.go(
        says(get(account="nurse", headers={"X-Api-Key": "short-one"}), text=leaks),
        says(("search_library", {"query": f"{API_KEY} {JWT}"})),
        says(finish(reason=leaks)),
    )
    assert "I saw [removed]" in world.ledger().jobs(world.live.run)[0].reason
    files = [path for path in (tmp_path / "data").rglob("*") if path.is_file()]
    assert {path.suffix for path in files} >= {".jsonl"}
    trace = (tmp_path / "data/traces" / f"{world.live.run}.jsonl").read_text()
    assert "[removed]" in trace
    for secret in (*PLANTED, "a-key-with-an-unusual-form", "short-one"):
        assert secret not in trace
        assert json.dumps(secret)[1:-1] not in trace
    for path in files:
        assert not any(s.encode() in path.read_bytes() for s in (JWT, API_KEY, PASSWORD)), path


def test_secrets_are_removed_however_deep_they_are(tmp_path: Path) -> None:
    trace = Trace(tmp_path, "R-1", ("hunter-two-two",))
    trace.add("x", a=[{"b": ("hunter-two-two", {"password": "p"})}], c={JWT: 1}, d=PosixLike())
    text = (tmp_path / "R-1.jsonl").read_text()
    assert "hunter-two-two" not in text and JWT not in text and '"password": "[removed]"' in text


class PosixLike:
    def __str__(self) -> str:
        return f"path with {API_KEY}"


def test_a_private_run_writes_nothing(tmp_path: Path) -> None:
    """The holdout exam: its apps, replies and flaws must not be on disk afterwards."""
    world = AgentWorld(tmp_path)
    result = world.go(job=world.job(private=True))
    assert result.jobs[0].status == "completed" and not (tmp_path / "data").exists()
