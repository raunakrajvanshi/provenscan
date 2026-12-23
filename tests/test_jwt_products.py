"""Products that aren't like the practice app. An odd reply must never become a finding."""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from practice_app.app import verifiers
from provenscan.gateway.models import GatewayResult
from tests.jwt_world import JWT_ENTRIES, JwtWorld

Answer = tuple[int, Any]
Handler = Callable[[str, str, str, dict[str, Any]], Answer]


def around(world: JwtWorld, change: Callable[[Handler], Handler]) -> None:
    """Put something in front of the product's own replies."""
    world.clinic._answer = change(world.clinic._answer)  # type: ignore[method-assign]  # pyright: ignore[reportPrivateUsage]


def reasons(world: JwtWorld, verdict: str = "") -> list[str]:
    checks = world.ledger().checks(world.live.run)
    return [c["reason"] for c in checks if verdict in ("", c["verdict"])]


def test_a_polite_refusal_is_not_acceptance(tmp_path: Path) -> None:
    """Some products answer every bad token with status 200 and a message."""

    def polite(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            status, shown = usual(method, path, token, body)
            return (200, {"error": "Please sign in"}) if status == 401 else (status, shown)

        return answer

    world = JwtWorld(tmp_path, "JWT-01", "JWT-07")
    around(world, polite)
    result = world.go("JWT-01", "JWT-02", "JWT-03", "JWT-05", "JWT-07")
    assert world.found(result) == {(one, world.page(one)) for one in ("JWT-01", "JWT-07")}


def test_a_page_that_everybody_may_open_shows_nothing(tmp_path: Path) -> None:
    def public(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            if path in ("/messages", "/reports"):
                return 200, {"news": "The clinic is open"}
            return usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path)
    around(world, public)
    result = world.go("JWT-01", "JWT-03", "JWT-07", "JWT-08")
    assert not result.findings
    assert (
        reasons(world, "skipped").count("anyone can open it, so it shows nothing about tokens") > 7
    )


def test_a_page_that_always_changes_is_left_out(tmp_path: Path) -> None:
    def growing(usual: Handler) -> Handler:
        seen: list[int] = []

        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            seen.append(1)
            status, shown = usual(method, path, token, body)
            return status, [*seen] if path == "/reports" and status == 200 else shown

        return answer

    world = JwtWorld(tmp_path, "JWT-01")  # it's planted, but it can't be proven like this
    around(world, growing)
    result = world.go("JWT-01")
    assert not result.findings
    assert any("changes from one request to the next" in one for one in reasons(world, "skipped"))


def test_a_page_whose_contents_changed_since_is_compared_again(tmp_path: Path) -> None:
    """Another test may have changed something. The flaw is still found, and nothing is invented."""

    def edited(usual: Handler) -> Handler:
        seen: list[str] = []

        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            status, shown = usual(method, path, token, body)
            if path == "/reports" and status == 200:
                seen.append(token)
                shown = {**shown, "version": 1 + (len(seen) > 2)}
            return status, shown

        return answer

    world = JwtWorld(tmp_path, "JWT-01")
    around(world, edited)
    assert world.found(world.go("JWT-01")) == {("JWT-01", "GET /reports")}


def test_tokens_that_are_not_jwts_only_get_the_sign_out_test(tmp_path: Path) -> None:
    def opaque(usual: Handler) -> Handler:
        real: dict[str, str] = {}

        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            status, shown = usual(method, path, real.get(token, token), body)
            if path.startswith(("/login", "/auth/")) and status == 200:
                name = f"opaque-session-{len(real):08}"
                real[name] = shown["access_token"]
                return 200, {"access_token": name}
            return status, shown

        return answer

    world = JwtWorld(tmp_path, *JWT_ENTRIES)
    around(world, opaque)
    result = world.go()
    assert world.found(result) == {("JWT-07", "GET /timeline")}
    assert "its token isn't a JSON Web Token" in reasons(world, "skipped")


def test_a_check_that_fails_only_once_proves_nothing(tmp_path: Path) -> None:
    def flickering(usual: Handler) -> Handler:
        failed: set[tuple[str, str]] = set()

        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            header = token.split(".")[0] if token.count(".") == 2 else ""
            unsigned = token.endswith(".") and header
            if unsigned and path == "/billing" and not failed:
                failed.add((path, header))
                claims = verifiers.split_token(token)[1]
                return usual(method, path, world.clinic.tokens._sign(claims), body)  # pyright: ignore[reportPrivateUsage]
            return usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path)
    around(world, flickering)
    result = world.go("JWT-01")
    assert not result.findings
    assert reasons(world, "inconclusive") == ["this didn't give a clear reply: none"]


def test_a_sign_out_that_fails_proves_nothing(tmp_path: Path) -> None:
    def broken(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            return (404, "") if path == "/auth/logout" else usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path, "JWT-07")
    around(world, broken)
    result = world.go("JWT-07")
    assert not result.findings and result.jobs[0].status == "failed"
    assert set(reasons(world, "inconclusive")) == {"the sign-out request itself failed"}


def test_a_sign_out_may_take_a_moment(tmp_path: Path) -> None:
    def slow(usual: Handler) -> Handler:
        ended: dict[str, float] = {}

        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            if path == "/auth/logout":
                ended[token] = world.live.now.timestamp()
                return 204, ""
            late = world.live.now.timestamp() - ended.get(token, float("inf")) > 3
            return (401, "") if late else usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path)
    around(world, slow)
    result = world.go("JWT-07")
    assert not result.findings and result.jobs[0].status == "completed"


def test_a_clock_that_is_a_little_late_is_not_a_flaw(tmp_path: Path) -> None:
    """Sixty seconds are allowed unless the owner says otherwise."""

    def late(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            world.clinic.now -= 55
            return usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path)
    around(world, late)
    result = world.go("JWT-06")
    assert not result.findings and result.jobs[0].status == "completed"


def test_the_public_key_can_come_from_the_documents(tmp_path: Path) -> None:
    def hidden(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            return (404, "") if "jwks" in path else usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path, "JWT-02")
    around(world, hidden)
    result = world.go("JWT-02")
    assert result.jobs[0].status == "failed" and "no case" in result.jobs[0].reason
    assert "no public key can be found" in reasons(world, "skipped")
    again = JwtWorld(tmp_path / "again", "JWT-02")
    around(again, hidden)
    text = (
        f"Tokens are signed with this key:\n\n{again.clinic.tokens.public_pem.decode()}\nKeep it."
    )
    again.document(info={"title": "Clinic", "version": "1", "description": text})
    assert again.found(again.go("JWT-02")) == {("JWT-02", "GET /billing")}


def test_an_app_that_loads_its_key_without_the_last_line_break_is_caught(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-02")
    world.clinic.tokens.public_pem = world.clinic.tokens.public_pem.rstrip(b"\n")
    assert world.found(world.go("JWT-02")) == {("JWT-02", "GET /billing")}
    [candidate] = world.ledger().candidates(world.live.run)
    assert "without the last line break" in candidate.claim


@pytest.mark.parametrize("header", ["jku", "x5u", "kid"])
def test_each_header_is_tried(tmp_path: Path, header: str) -> None:
    """The product trusts only one of them."""

    def only(usual: Handler) -> Handler:
        def answer(method: str, path: str, token: str, body: dict[str, Any]) -> Answer:
            if path == "/documents" and token.count(".") == 2 and not token.endswith("."):
                has = verifiers.split_token(token)[0]
                if header == "kid" and str(has.get("kid", "")).startswith("provenscan-"):
                    return usual(method, path, world.clinic.issued[0], body)
                if "jwk" in has or ({"jku", "x5u"} - {header}) & set(has):
                    return 401, ""
            return usual(method, path, token, body)

        return answer

    world = JwtWorld(tmp_path, *(["JWT-05"] if header != "kid" else []))
    around(world, only)
    assert world.found(world.go("JWT-05")) == {("JWT-05", "GET /documents")}
    [candidate] = world.ledger().candidates(world.live.run)
    assert f"{header} header" in candidate.claim


def test_a_run_that_is_stopped_ends_at_once(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path)
    usual, count = world.ask, list[str]()

    async def stops(request: dict[str, Any]) -> GatewayResult:
        count.append(json.dumps(request))
        if len(count) == 12:
            world.live.control.stop("Olive Owner", "enough", world.live.run)
        return await usual(request)

    result = world.go("JWT-01", "JWT-02", ask=stops)
    assert not result.findings and {job.status for job in result.jobs} == {"blocked"}
    assert len(world.clinic.arrived) < 14
