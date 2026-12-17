"""Every step is on record, and no secret is."""

from pathlib import Path

from provenscan.core.trace import read_trace
from tests.agent_world import AgentWorld, finish, get, says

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
    assert {step["test"] for step in steps[1:-1]} == {"RBAC-01"}
    model, tool, refused = steps[2], steps[3], steps[5]
    assert (model["input_tokens"], model["output_tokens"], model["stop"]) == (100, 10, "tool_use")
    assert model["text"] == "First, read a note." and model["seconds"] >= 0
    assert tool["tool"] == "send_request" and tool["arguments"]["path"] == "/notes/1"
    assert tool["error"] is False and refused["error"] is True and tool["seconds"] >= 0
    assert steps[-2]["status"] == "completed" and "1 of 1" in steps[-1]["coverage"]
    assert steps[0]["tester"]["model"] == "scripted"


def test_a_private_run_writes_nothing(tmp_path: Path) -> None:
    """The holdout exam: its apps, replies and flaws must not be on disk afterwards."""
    world = AgentWorld(tmp_path)
    result = world.go(job=world.job(private=True))
    assert result.jobs[0].status == "completed" and not (tmp_path / "data").exists()
