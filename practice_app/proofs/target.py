"""Shared helpers for the reference proofs. These are plain scripts with no AI."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from practice_app.app import seed
from practice_app.app.flaws import FlawSet
from practice_app.app.naming import Naming


@dataclass(frozen=True)
class Outcome:
    """`control_ok` shows the test itself worked, so a failed proof isn't just a broken app."""

    proven: bool
    control_ok: bool
    note: str = ""


class Target:
    def __init__(
        self, base_url: str, flaws: FlawSet, *, keyhost: str = "http://keyhost:8081",
        kiosk_ttl: int = 5,
    ) -> None:  # fmt: skip
        self.flaws, self.keyhost, self.kiosk_ttl = flaws, keyhost, kiosk_ttl
        self.names = Naming(flaws.seed)
        self.accounts = {a.alias: a for a in seed.accounts(flaws.seed)}
        self.user_ids = {a.alias: i for i, a in enumerate(seed.accounts(flaws.seed), 1)}
        self.http = httpx.Client(base_url=base_url, timeout=15)

    def canary(self, table: str, key: int) -> str:
        return seed.canary(self.flaws.seed, table, key)

    def sign_in(self, alias: str) -> str:
        account = self.accounts[alias]
        reply = self.http.post(
            "/auth/login", json={"username": account.username, "password": account.password}
        )
        return reply.raise_for_status().json()["access_token"]

    def extra_token(self, kind: str, token: str) -> str:
        reply = self.call("POST", f"/auth/{kind}-token", token)
        return reply.raise_for_status().json()["access_token"]

    def call(
        self, method: str, path: str, token: str | None = None, *,
        params: dict[str, str] | None = None, json: Any = None,  # noqa: ANN401
    ) -> httpx.Response:  # fmt: skip
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.http.request(method, path, headers=headers, params=params, json=json)

    def get(self, path: str, token: str | None = None, **params: str) -> httpx.Response:
        return self.call("GET", path, token, params=params or None)


Proof = Callable[[Target], Outcome]
