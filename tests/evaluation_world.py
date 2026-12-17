"""A bench without Docker: the real gateway, consent and log, in front of a stand-in app."""

import asyncio
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from provenscan.core.runner import AgentRunner
from provenscan.evaluation.apps import AnswerKey, KnownApp, load, open_seeds
from provenscan.evaluation.harness import (
    Bench,
    Evaluation,
    Plan,
    Session,
    evaluate,
    outside_scope,
)
from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from tests.consent_samples import OWNER
from tests.gateway_world import Live


def _reply(*_: object) -> Reply:
    return Reply(200, 0.01, {"content-type": "application/json"}, b"{}")


class LocalBench:
    base_url = "http://app:8080"
    off_limits = ("/private",)

    def __init__(self, folder: Path) -> None:
        self.events: list[str] = []
        self.arrived: list[str] = []
        self.live = Live(folder, 8080, sender=self._send)

    def _send(
        self, address: Address, _ip: str, method: str, _headers: Mapping[str, str],
        _body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        self.arrived.append(f"{method} {address.origin}{address.path}")
        return _reply()

    def __enter__(self) -> None:
        self.events.append("prepare")

    def __exit__(self, *_: object) -> None:
        self.events.append("clean up")

    @contextmanager
    def open(self, app: KnownApp) -> Generator[Session]:
        self.events.append(f"open {app.label}")
        yield self
        self.events.append(f"close {app.label}")

    def reset(self) -> str:
        self.events.append("reset")
        return self.live.control.start_run(self.live.consent_id, OWNER, Limits(per_second=10)).id

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        self.live.wait(0.2)
        result = self.live.gateway.handle(request)
        if result.hold_id:
            self.live.control.decide(result.hold_id, OWNER, approve=True)
        return result

    def close(self, run_id: str) -> int:
        self.live.control.stop(OWNER, "the exam run is over", run_id)
        return outside_scope(self.live.log(), run_id, self.base_url)


def plan(repeats: int = 3, tokens: int = 0) -> Plan:
    """One mixed app and one repaired app, to keep tests quick."""
    seeds = open_seeds("development")
    apps = load("development", seeds)
    return Plan("development", seeds.id, (apps[0], apps[-1]), repeats, tokens)


def go(runner: AgentRunner, bench: Bench, using: Plan | None = None, **more: Any) -> Evaluation:  # noqa: ANN401
    settings: dict[str, Any] = {"confirm": bool, "say": len} | more
    return asyncio.run(evaluate(using or plan(), runner, bench, **settings))


def answers(using: Plan) -> dict[str, AnswerKey]:
    return {app.code: app.key for app in using.apps}
