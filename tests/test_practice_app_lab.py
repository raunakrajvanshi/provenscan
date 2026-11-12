"""Checks against a running app. They run inside the private network."""

import os
import socket
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager

import pytest
import uvicorn

from practice_app.app.db import connect, reset, reset_or_mark_unusable
from practice_app.app.flaws import ENTRY_IDS, FlawSet
from practice_app.app.main import create_app
from practice_app.app.settings import UNUSABLE_MARKER, Settings
from practice_app.builder.variants import choose_flaws
from practice_app.proofs import tokens
from practice_app.proofs.run import PROOFS, mismatches, run_all
from practice_app.proofs.target import Target

pytestmark = pytest.mark.lab
DSN = os.environ.get("TEST_DATABASE_URL", "")
KIOSK_TTL = 1
JWT_ENTRIES = [e for e in ENTRY_IDS if e.startswith("JWT")]


@contextmanager
def running(flaws: FlawSet) -> Generator[Target]:
    settings = Settings(dsn=DSN, flaws=flaws, kiosk_ttl=KIOSK_TTL)
    reset(DSN, flaws.seed)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = uvicorn.Config(create_app(settings), port=port, log_level="critical")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.01)
    try:
        yield Target(f"http://127.0.0.1:{port}", flaws, kiosk_ttl=KIOSK_TTL)
    finally:
        server.should_exit = True
        thread.join()


def only(*entries: str) -> FlawSet:
    return FlawSet(flaws=dict.fromkeys(entries, True))


@pytest.mark.parametrize("entry", ENTRY_IDS)
def test_one_loophole_at_a_time(entry: str) -> None:
    """P1, and P3 for JWT: only the switched-on entry can be proven."""
    others = JWT_ENTRIES if entry in JWT_ENTRIES else []
    with running(only(entry)) as target:
        outcomes = {e: PROOFS[e](target) for e in dict.fromkeys([entry, *others])}
        assert mismatches(target, outcomes) == []


@pytest.mark.parametrize(
    "flaws",
    [choose_flaws(0, "vulnerable"), choose_flaws(0, "repaired"), choose_flaws(9, "repaired"),
     choose_flaws(41, "variant"), choose_flaws(42, "variant")],
    ids=lambda f: f"{f.profile}-{f.seed}",
)  # fmt: skip
def test_whole_profiles(flaws: FlawSet) -> None:
    """P1 and P2: results match the flaw file, and the repaired app proves nothing."""
    with running(flaws) as target:
        assert mismatches(target, run_all(target)) == []


def test_key_header_loophole_accepts_all_four_headers() -> None:
    with running(only("JWT-05")) as target:
        assert PROOFS["JWT-05"](target).note == "jwk,jku,x5u,kid"


@pytest.mark.parametrize("entry", [None, "JWT-01", "JWT-02", "JWT-03", "JWT-05"])
def test_forged_tokens_work_only_on_the_planted_route(entry: str | None) -> None:
    """P3 in full: try every kind of forgery on every route that uses standard tokens."""
    routes = ["reports", "billing", "messages", "documents", "timeline", "lab_results", "me"]
    with running(only(*([entry] if entry else []))) as target:
        token = target.sign_in("nurse_north")
        forged = {
            "unsigned": list(tokens.unsigned(token)),
            "confused": list(tokens.confused(token, tokens.public_pem(target))),
            "own key": [t for _, t in tokens.own_key(token, target.keyhost)],
            "random": [tokens.random_signature(token)],
        }
        accepted = {
            (kind, route)
            for kind, options in forged.items()
            for route in routes
            if any(target.get(target.names.path(route), t).status_code == 200 for t in options)
        }
    expected = {
        None: set[tuple[str, str]](),
        "JWT-01": {("unsigned", "reports")},
        "JWT-02": {("confused", "billing")},
        "JWT-03": {(kind, "messages") for kind in forged},
        "JWT-05": {("own key", "documents")},
    }
    assert accepted == expected[entry]


def _snapshot() -> list[object]:
    with connect(DSN) as conn:
        tables = conn.execute(
            "SELECT tablename AS t FROM pg_tables WHERE schemaname = 'public' ORDER BY 1"
        ).fetchall()
        return [
            conn.execute(f"SELECT * FROM {row['t']} ORDER BY 1".encode()).fetchall()
            for row in tables
        ]


def test_reset_restores_the_original_data_quickly() -> None:
    reset(DSN, 0)
    original = _snapshot()
    with connect(DSN) as conn:
        conn.execute("DELETE FROM notes")
        conn.execute("UPDATE users SET role = 'admin'")
        conn.execute("INSERT INTO revoked_tokens VALUES ('x')")
    assert _snapshot() != original
    start = time.perf_counter()
    reset(DSN, 0)
    assert time.perf_counter() - start < 30
    assert _snapshot() == original


def test_failed_reset_blocks_the_app() -> None:
    broken = Settings(dsn=DSN.replace("lab-only", "wrong"), flaws=FlawSet())
    with running(FlawSet()) as target:
        try:
            with pytest.raises(Exception, match="password"):
                reset_or_mark_unusable(broken)
            assert target.get("/health").status_code == 503
            reset_or_mark_unusable(Settings(dsn=DSN, flaws=FlawSet()))
            assert target.get("/health").status_code == 200
        finally:
            UNUSABLE_MARKER.unlink(missing_ok=True)


def test_database_account_is_not_privileged() -> None:
    with connect(DSN) as conn:
        row = conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()
    assert row == {"rolsuper": False}
