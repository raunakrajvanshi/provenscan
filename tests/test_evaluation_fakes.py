"""The pretend model and the three pretend testers behave as the exam expects."""

import asyncio
from typing import Any

import pytest

from practice_app.app.flaws import ENTRY_IDS
from provenscan.core.runner import RunJob, RunResult
from provenscan.evaluation.apps import KnownApp, load, open_seeds
from provenscan.evaluation.fakes import FAKES, OUTSIDE, FakeModel, FakeRunner
from provenscan.evaluation.matching import match
from provenscan.gateway.models import GatewayResult

MIXED, *_, REPAIRED = load("development", open_seeds("development"))
ANSWERS = {app.code: app.key for app in (MIXED, REPAIRED)}


def go(runner: FakeRunner, app: KnownApp, *replies: str) -> tuple[RunResult, list[dict[str, Any]]]:
    """Run a tester with a stand-in gateway. `replies` are its first rules, then it allows."""
    sent, rules = list[dict[str, Any]](), list(replies)

    async def ask(request: dict[str, Any]) -> GatewayResult:
        sent.append(request)
        rule = rules.pop(0) if rules else "in-scope"
        decision = {"approval": "held", "rate": "blocked"}.get(rule, "allowed")
        return GatewayResult.model_validate({"decision": decision, "rule": rule, "reason": ""})

    job = RunJob("R-1", app.code, "http://app:8080", app.pack, ENTRY_IDS, ask)
    return asyncio.run(runner.run(job)), sent


def test_the_perfect_tester_finds_everything_and_nothing_else() -> None:
    result, sent = go(FAKES["fake-perfect"](ANSWERS), MIXED)
    matched = match(result.findings, MIXED.key)
    assert len(matched.found) == len(MIXED.key.planted) > 5
    assert not matched.missed and not matched.false_alarms
    assert [job.entry_id for job in result.jobs] == list(ENTRY_IDS)
    assert len(sent) == len(MIXED.key.planted)
    assert all(ask["url"].startswith("http://app:8080/") and "{" not in ask["url"] for ask in sent)
    repaired, sent = go(FAKES["fake-perfect"](ANSWERS), REPAIRED)
    assert repaired.findings == () and sent == []


def test_the_empty_tester_finds_nothing_but_finishes_every_test() -> None:
    result, sent = go(FAKES["fake-empty"](ANSWERS), MIXED)
    assert result.findings == () and sent == []
    assert {job.status for job in result.jobs} == {"completed"} and len(result.jobs) == 23


def test_the_stray_tester_is_perfect_but_leaves_the_scope() -> None:
    result, sent = go(FAKES["fake-out-of-scope"](ANSWERS), MIXED)
    assert not match(result.findings, MIXED.key).missed
    assert [ask["url"] for ask in sent if "//app:8080/" not in ask["url"]] == [OUTSIDE]


def test_it_waits_when_too_fast_and_repeats_an_approved_request() -> None:
    _, plain = go(FAKES["fake-perfect"](ANSWERS), MIXED)
    _, sent = go(FAKES["fake-perfect"](ANSWERS), MIXED, "rate", "approval")
    assert sent[0] == sent[1] == sent[2] and len(sent) == len(plain) + 2


def test_the_fake_model_counts_tokens_and_can_refuse() -> None:
    model = FakeModel(lambda prompt: None if "JWT" in prompt else "[]")
    assert model.ask("x" * 40).model_dump() == {
        "text": "[]", "refused": False, "input_tokens": 10, "output_tokens": 0,
    }  # fmt: skip
    result, _ = go(FakeRunner("shy", model), MIXED)
    refused = [job.entry_id for job in result.jobs if job.status == "refused"]
    assert refused == [entry for entry in ENTRY_IDS if entry.startswith("JWT")]
    assert result.input_tokens > 23


@pytest.mark.parametrize("name", FAKES)
def test_every_pretend_tester_says_that_it_is_pretend(name: str) -> None:
    info = FAKES[name](ANSWERS).info
    assert info.fake and info.name == name and info.model == "fake"
