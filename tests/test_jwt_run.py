"""Each planted verifier triggers only its own test, and repaired ones none (09: 4.1, 4.2)."""

import json
import time
from pathlib import Path

import pytest

from provenscan.runners.checks_only import ChecksOnlyRunner
from tests import library_world
from tests.jwt_world import JWT_ENTRIES, KEY_HOST, JwtWorld


def expected(world: JwtWorld, *flaws: str) -> set[tuple[str, str]]:
    return {(flaw, world.page(flaw)) for flaw in flaws}


def no_token_anywhere(world: JwtWorld) -> None:
    """No genuine or changed token, and no secret, in any file that the run wrote."""
    tokens = {token for _, token in world.clinic.seen if token} | set(world.clinic.issued)
    assert len(tokens) > 20
    signatures = {one.rsplit(".", 1)[-1] for one in tokens if len(one.rsplit(".", 1)[-1]) > 20}
    bodies = {one.split(".")[1] for one in tokens if one.count(".") == 2}
    files = [path for path in world.folder.rglob("*") if path.is_file()]
    written = "\n".join(path.read_bytes().decode(errors="replace") for path in files)
    assert "GET /reports" in written  # we do look at the right files
    leaked = [one for one in signatures | bodies if one in written]
    assert not leaked and "changeme" not in written


@pytest.mark.parametrize("flaw", JWT_ENTRIES)
def test_a_planted_verifier_triggers_only_its_own_test(tmp_path: Path, flaw: str) -> None:
    world = JwtWorld(tmp_path, flaw, number=int(flaw[-1]) % 3)
    result = world.go()
    assert world.found(result) == expected(world, flaw)
    assert all(finding.proven for finding in result.findings)
    assert {job.status for job in result.jobs} == {"completed"} and not result.leftovers
    if world.clinic.names.path("reports") == "/reports":
        no_token_anywhere(world)


@pytest.mark.parametrize(("noisy", "slow"), [(False, 0), (True, 0), (True, 0.4)])
def test_a_repaired_product_has_nothing_to_report(tmp_path: Path, noisy: bool, slow: float) -> None:
    world = JwtWorld(tmp_path, noisy=noisy, slow=slow, small=noisy)
    result = world.go()
    assert not result.findings and {job.status for job in result.jobs} == {"completed"}
    verdicts = {v for entry in JWT_ENTRIES for v in world.verdicts(entry).values()}
    assert verdicts <= {"no_flaw", "skipped"}
    no_token_anywhere(world)


def test_every_planted_problem_is_found_in_a_noisy_and_slow_product(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, *JWT_ENTRIES, noisy=True, slow=0.4, small=False)
    result = world.go()
    assert world.found(result) == expected(world, *JWT_ENTRIES)
    no_token_anywhere(world)


# The decision order


def test_if_any_signature_works_that_is_the_only_forgery_reported(tmp_path: Path) -> None:
    """09: P1. The page would accept an unsigned token as well, but for another reason."""
    world = JwtWorld(tmp_path, "JWT-03")
    result = world.go("JWT-01", "JWT-02", "JWT-05")
    assert {finding.entry_id for finding in result.findings} == {"JWT-03"}
    page = world.page("JWT-03")
    for candidate in world.ledger().candidates(world.live.run):
        assert candidate.endpoint == page and "the signature isn't checked" in candidate.claim
        assert "edited to name spare_doctor_south" in candidate.claim
        assert len(candidate.evidence_ids) == 4 and candidate.control_evidence_ids


def test_the_pages_are_looked_at_once_for_all_tests(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path)
    world.go("JWT-01")
    first = len(world.clinic.arrived)
    again = JwtWorld(tmp_path / "more")
    again.go("JWT-01", "JWT-02")
    # JWT-02 sends four changed tokens to each page, and doesn't repeat the controls.
    assert len(again.clinic.arrived) - first < 60


def test_a_flaw_has_its_proof_and_its_controls(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-02")
    world.go("JWT-02")
    [candidate] = world.ledger().candidates(world.live.run)
    assert len(candidate.evidence_ids) == 2 and len(candidate.control_evidence_ids) >= 5
    with world.live.records.open() as db:
        proof = [db.evidence(one) for one in candidate.evidence_ids]
        control = [db.evidence(one) for one in candidate.control_evidence_ids]
    for one in proof:
        assert one and one["request"]["forge"]["kind"] == "public-key"
        assert one["response"]["status"] == 200
    kinds = {json.dumps((one or {})["request"].get("forge")) for one in control}
    assert '{"kind": "random-signature"}' in kinds and "null" in kinds


def test_the_header_test_uses_only_our_own_key_host(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-05")
    world.go("JWT-05")
    assert world.clinic.files
    assert all(url.startswith(KEY_HOST) for url in world.clinic.fetched)


# What this test needs


def test_without_a_key_host_the_rest_is_still_tested(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, key_host="")
    world.go("JWT-05")
    checks = [c for c in world.ledger().checks(world.live.run) if c["verdict"] == "no_flaw"]
    assert checks and all("(jku, x5u) weren't tried" in c["reason"] for c in checks)


def test_without_an_approved_list_no_secret_is_tried(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-04")
    library = library_world.World(tmp_path)
    library.approve("JWT-04", lists=False)
    world.library = library.library
    result = world.go("JWT-04")
    [job] = result.jobs
    assert job.status == "blocked" and "WEAK-SECRETS can't be used: not approved" in job.reason
    assert not world.clinic.arrived


def test_the_secret_itself_is_never_told(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, "JWT-04")
    world.go("JWT-04")
    [candidate] = world.ledger().candidates(world.live.run)
    assert "on the list of weak ones" in candidate.claim
    checks = json.dumps(world.ledger().checks(world.live.run))
    assert "changeme" not in candidate.model_dump_json() + checks


def test_the_wait_for_the_end_follows_the_owners_clock_difference(tmp_path: Path) -> None:
    waits: list[float] = []
    for seconds in (60, 10):
        world = JwtWorld(tmp_path / str(seconds))
        table = world.pack.permissions | {"clock_difference_seconds": seconds}
        world.pack = world.pack.model_copy(update={"permissions": table})
        world.go("JWT-06")
        waits.append(max(world.waits))
    assert 60 < waits[0] <= 75 and 10 < waits[1] <= 25


def test_a_token_that_lasts_long_is_not_waited_for(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, desk_seconds=900)
    result = world.go("JWT-06")
    [job] = result.jobs
    assert job.status == "failed" and "no case" in job.reason  # so it isn't counted as covered
    assert max(world.waits, default=0) == 0
    shown = [c["reason"] for c in world.ledger().checks(world.live.run)]
    assert "its token lasts 15 minutes, too long to wait for" in shown


def test_one_sign_out_covers_every_page_of_an_account(tmp_path: Path) -> None:
    world = JwtWorld(tmp_path, small=False)
    world.go("JWT-07")
    assert world.clinic.arrived.count("POST /auth/logout") == 2  # a spare doctor and an admin
    assert len(world.verdicts("JWT-07")) > 10


def test_the_runner_without_ai_uses_the_real_clock() -> None:
    runner = ChecksOnlyRunner(None)  # pyright: ignore[reportArgumentType]
    assert runner.clock is time.time
