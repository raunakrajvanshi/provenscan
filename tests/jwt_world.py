"""The stand-in clinic with real login tokens, checked by the practice app's own verifiers.

Time only moves when a test sends something or waits, so nothing here is slow."""

import random
import time
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx

from practice_app.app import verifiers
from practice_app.app.flaws import FlawSet
from practice_app.app.seed import SERVICE_KINDS
from provenscan.gateway.models import GatewayResult, Limits
from provenscan.gateway.scope import Address
from provenscan.gateway.sender import Reply
from tests.clinic_world import Clinic, ClinicWorld, Row, Session

JWT_ENTRIES = tuple(f"JWT-0{n}" for n in range(1, 9))
KEY_HOST = "http://keyhost:8081"
PAGES = {
    "JWT-01": "reports", "JWT-02": "billing", "JWT-03": "messages", "JWT-04": "devices",
    "JWT-05": "documents", "JWT-06": "checkin", "JWT-07": "timeline", "JWT-08": "lab_results",
}  # fmt: skip


class JwtClinic(Clinic):
    def __init__(
        self, *flaws: str, number: int = 0, noisy: bool = False, slow: float = 0,
        desk_seconds: int = 5,
    ) -> None:  # fmt: skip
        super().__init__(*flaws, number=number)
        self.noisy, self.slow, self.random = noisy, slow, random.Random(1)
        self.now = time.time()
        self.files: dict[str, bytes] = {}
        """What the key host has."""
        self.fetched: list[str] = []
        self.revoked: set[str] = set()
        self.issued: list[str] = []
        self.seen: list[tuple[str, str]] = []
        """Every page that was asked for, with the token that came."""
        chosen = FlawSet(flaws={one: True for one in flaws if one.startswith("JWT")})
        self.tokens = verifiers.TokenService(chosen, desk_seconds, self.revoked.__contains__)
        self.kinds = {self.names.path(kind): kind for kind in SERVICE_KINDS}

    @contextmanager
    def around(self) -> Generator[None]:
        """The verifiers read this clock, and get keys from the key host's files."""
        clock = SimpleNamespace(time=lambda: self.now)
        with patch.object(verifiers, "time", clock), patch.object(httpx, "get", self._fetch):
            yield

    def _fetch(self, url: str, **_: Any) -> httpx.Response:  # noqa: ANN401
        self.fetched.append(url)
        path = url.removeprefix(KEY_HOST)
        status = 200 if path in self.files else 404
        return httpx.Response(
            status, content=self.files.get(path, b""), request=httpx.Request("GET", url)
        )

    def answer(self, method: str, path: str, token: str, body: Row) -> tuple[int, Any]:
        self.waited = self.slow * (0.8 + 0.4 * self.random.random())
        self.seen.append((path, token))
        with self.around():
            status, shown = self._answer(method, path, token, body)
        if self.noisy and status == 200 and "token" not in str(shown)[:20]:
            extra = {"request_id": self.random.randbytes(6).hex(), "ms": self.random.random()}
            shown = {"data": shown, **extra}
        return status, shown

    def _token(self, token: str) -> tuple[int, Any]:
        self.issued.append(token)
        return 200, {"access_token": token, "token_type": "bearer"}

    def _answer(self, method: str, path: str, token: str, body: Row) -> tuple[int, Any]:
        if path in ("/login", "/auth/login"):
            assert self.passwords[body["username"]] == body["password"]
            self.arrived.append(f"{method} {path}")
            return self._token(self.tokens.issue(self._user(body["username"])))
        if path == "/.well-known/jwks.json":
            self.arrived.append(f"{method} {path}")
            return 200, self.tokens.jwks()
        kind = self.kinds.get(path)
        try:
            claims = getattr(self.tokens, kind or "standard")(token)
            user = self._user(str(claims["sub"]))
        except (verifiers.TokenError, IndexError):
            self.arrived.append(f"{method} {path}")
            return 401, {"detail": "Invalid token"}
        if path == "/auth/logout":
            self.arrived.append(f"{method} {path}")
            self.revoked.add(claims["jti"])
            return 204, ""
        if path.startswith("/auth/"):
            self.arrived.append(f"{method} {path}")
            give = getattr(self.tokens, f"issue_{path.split('/')[-1].removesuffix('-token')}")
            return self._token(give(user))
        if kind:
            self.arrived.append(f"{method} {path}")
            return 200, self.show({"viewer": user["username"], "items": self._items(kind, user)})
        self.sessions[token] = Session(user["id"], str(claims["role"]))
        return super().answer(method, path, token, body)

    def _user(self, name: str) -> Row:
        return [u for u in self.tables["users"].values() if u["username"] == name][0]

    def _items(self, kind: str, user: Row) -> list[Row]:
        rows = [r for r in self.tables["service_records"].values()
                if (r["kind"], r["clinic_id"]) == (kind, user["clinic_id"])]  # fmt: skip
        return [{name: row[name] for name in ("id", "title", "reference")} for row in rows]


class JwtWorld(ClinicWorld):
    clinic: JwtClinic

    def __init__(
        self, folder: Path, *flaws: str, number: int = 0, entries: tuple[str, ...] = JWT_ENTRIES,
        key_host: str = KEY_HOST, small: bool = True, **more: Any,  # noqa: ANN401
    ) -> None:  # fmt: skip
        clinic = JwtClinic(*flaws, number=number, **more)
        super().__init__(folder, number=number, clinic=clinic, entries=entries, key_host=key_host)
        self.live.names["keyhost"] = ["127.0.0.1"]
        if small:  # every kind of token and every verifier, but fewer ordinary pages
            keep = ("/auth/", "/.well-known/", *clinic.kinds)
            me = clinic.names.path("me")
            paths = {path: item for path, item in self.pack.openapi["paths"].items()
                     if path.startswith(keep) or path == me}  # fmt: skip
            self.document(paths=paths)

    def _send(
        self, address: Address, _ip: str, method: str, headers: Mapping[str, str],
        body: bytes | None, _limits: Limits,
    ) -> Reply:  # fmt: skip
        self.clinic.now = self.live.now.timestamp()
        if address.host == "keyhost":
            self.clinic.files[address.path] = body or b""
            return Reply(204, 0.01, {}, b"")
        return super()._send(address, _ip, method, headers, body, _limits)

    def document(self, **changes: Any) -> None:  # noqa: ANN401
        """Change the owner's API document."""
        self.pack = self.pack.model_copy(update={"openapi": self.pack.openapi | changes})

    async def ask(self, request: dict[str, Any]) -> GatewayResult:
        """Like the real thing, several requests fit in the short life of a token."""
        self.live.wait(-0.8)
        return await super().ask(request)

    def page(self, entry: str) -> str:
        return f"GET {self.clinic.names.path(PAGES[entry])}"
