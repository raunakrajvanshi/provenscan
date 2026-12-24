"""One inspection: it needs a clear yes, and the copy never outlives the check."""

import asyncio
import multiprocessing
import time
from collections.abc import Callable
from datetime import timedelta
from multiprocessing.connection import Connection
from pathlib import Path

import pytest

from provenscan.code_inspection import snapshot
from provenscan.code_inspection.scanner import Scan, Spot, scan
from provenscan.code_inspection.secrets import MARK, Hit
from provenscan.code_inspection.service import Inspection
from provenscan.code_inspection.snapshot import InspectionError, Snapshot
from provenscan.consent.service import ConsentDecision
from provenscan.core.runner import CodeRefused
from tests.clinic_world import ClinicWorld
from tests.code_world import PAGE, RUN, CodeWorld, commit
from tests.consent_samples import LEAD, OWNER
from tests.findings_world import REVIEWER, Desk, Scripted, claim, versions
from tests.jwt_world import JwtWorld

SECRET = "Quiet-Lantern-77"
FILES: dict[str, str | bytes] = {
    "src/app.py": PAGE,
    "src/mail.py": f'\nMAIL_PASSWORD = "{SECRET}"\n',
    "src/.env": f"KEY={SECRET}\n",
    "secret_plans/a.py": "plan = 1\n",
}


def spots(_: Snapshot) -> Scan:
    """What the rules would find, without starting Semgrep each time."""
    return Scan((
        Spot("no-check-of-the-record", "RBAC-01", (), "src/app.py", 7, 7, "No check."),
        Spot("sql-from-request", "SQLI-01", (), "src/app.py", 14, 14, "Built from text."),
    ), ("Go: 1 file",))  # fmt: skip


@pytest.fixture
def world(tmp_path: Path) -> CodeWorld:
    return CodeWorld(tmp_path, FILES)


def until(done: Callable[[], bool]) -> None:
    end = time.monotonic() + 5
    while not done():
        assert time.monotonic() < end, "it took too long"
        time.sleep(0.01)


# When it may start


def test_an_approved_project_can_be_read_and_then_nothing_is_left(world: CodeWorld) -> None:
    with world.start(look=spots) as code:
        assert code.listing("") == "src/app.py\nsrc/mail.py"
        assert "def read_note" in code.read("src/app.py", 1, None)
        assert code.search("fROM notes", "").count("src/app.py:") == 2
        assert world.left() == [RUN, f"{RUN}.lock"]
    assert world.left() == []
    record = world.inspector().record(RUN)
    assert record and record.deleted_at == world.now and record.files == 2
    assert record.commit == world.commit and record.folders == ("src",)
    assert record.left_out == {snapshot.ENVIRONMENT: 1} and record.not_inspected == ("Go: 1 file",)
    assert [(one.kind, one.file, one.line) for one in record.secrets] == [
        ("value of a secret", "src/mail.py", 2)
    ]
    assert [(one.entry_id, one.endpoints) for one in record.leads] == [
        ("RBAC-01", ("GET /notes/{note_id}",)), ("SQLI-04", ("GET /search",)),
    ]  # fmt: skip
    assert [one.action for one in world.inspector().history(RUN)] == [
        "copy", "hide secrets", "scan", "delete",
    ]  # fmt: skip


@pytest.mark.parametrize("kinds", [("owner",), ("owner", "security"), ("security", "code_sharing")])
def test_every_approval_for_the_code_is_needed(tmp_path: Path, kinds: tuple[str, ...]) -> None:
    world = CodeWorld(tmp_path, FILES, approve=False)
    world.consent_id = world.permission(*kinds)
    with pytest.raises(InspectionError):
        world.start()
    assert world.left() == [] and world.inspector().record(RUN) is None


def test_option_1_never_gives_the_code(tmp_path: Path) -> None:
    world = CodeWorld(tmp_path, FILES, option="product_docs", code_scope=None)
    assert world.consent.check(world.consent_id).allowed
    with pytest.raises(InspectionError, match="Option 1"):
        world.start()
    assert not world.copies.exists()


def test_code_named_in_an_option_1_answer_is_refused_too(
    world: CodeWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A permission can't look like this. If one ever did, the option decides."""
    answer = world.consent.check(world.consent_id).model_copy(update={"option": "product_docs"})

    def check(_: str) -> ConsentDecision:
        return answer

    monkeypatch.setattr(world.consent, "check", check)
    assert answer.allowed and answer.code_scope
    with pytest.raises(InspectionError, match="Option 1"):
        world.inspector().scope(world.consent_id)


@pytest.mark.parametrize("when", [-2, 24 * 8])
def test_only_within_the_agreed_dates(world: CodeWorld, when: int) -> None:
    world.now += timedelta(hours=when)
    with pytest.raises(InspectionError):
        world.start()
    assert not world.copies.exists()


def test_not_after_a_withdrawal_nor_for_an_unknown_permission(world: CodeWorld) -> None:
    with pytest.raises(Exception, match="C-none"):
        world.inspector().start("C-none", RUN)
    world.consent.withdraw(world.consent_id, OWNER, "changed my mind")
    with pytest.raises(InspectionError):
        world.start()
    assert not world.copies.exists()


@pytest.mark.parametrize("run", ["", "..", "../x", "a/b", "a b", "x" * 101])
def test_a_run_cant_name_another_folder(world: CodeWorld, run: str) -> None:
    with pytest.raises(InspectionError, match="ID of a run"):
        world.start(run)


def test_one_inspection_for_each_run(world: CodeWorld) -> None:
    with world.start(), pytest.raises(InspectionError, match="already inspected"):
        world.start()
    with pytest.raises(InspectionError, match="already inspected"):
        world.start()


# Faults


def fault(_: Snapshot) -> list[Hit]:
    raise InspectionError("the search for secrets failed")


def crash(_: Snapshot) -> Scan:
    raise RuntimeError(SECRET)


def test_nothing_is_read_or_kept_if_the_search_for_secrets_fails(world: CodeWorld) -> None:
    looked: list[Snapshot] = []

    def look(copy: Snapshot) -> Scan:
        looked.append(copy)
        return Scan((), ())

    with pytest.raises(InspectionError, match="failed"):
        world.start(searches=(fault,), look=look)
    assert looked == [] and world.left() == []
    record = world.inspector().record(RUN)
    assert record and record.deleted_at and record.leads == ()
    assert "failed" in world.inspector().history(RUN)[-1].reason


def test_a_crash_leaves_no_copy_and_tells_no_secret(world: CodeWorld) -> None:
    with pytest.raises(RuntimeError):
        world.start(look=crash)
    assert world.left() == []
    assert world.inspector().history(RUN)[-1].reason == "stopped: RuntimeError"


def test_a_withdrawal_during_the_scan_ends_it(world: CodeWorld) -> None:
    def look(_: Snapshot) -> Scan:
        world.consent.withdraw(world.consent_id, OWNER, "stop")
        return Scan((), ())

    with pytest.raises(InspectionError):
        world.start(look=look)
    assert world.left() == []


# While it's open


def test_a_withdrawal_deletes_the_copy_at_once(world: CodeWorld) -> None:
    with world.start() as code:
        world.consent.withdraw(world.consent_id, OWNER, "stop")
        until(lambda: world.left() == [])  # nobody asked for anything in between
        for look in (lambda: code.listing(""), lambda: code.read("src/app.py", 1, None),
                     lambda: code.search("def", ""),
                     lambda: code.report("RBAC-01", "src/app.py", 1, "odd", "")):  # fmt: skip
            with pytest.raises(CodeRefused):
                look()
    [last] = [one for one in world.inspector().history(RUN) if one.action == "delete"]
    assert last.reason.startswith("consent ended")


def quiet(world: CodeWorld) -> Inspection:
    """Without the background watch, so that the question before each look stands alone."""
    inspector = world.inspector()
    inspector._every = 60  # pyright: ignore[reportPrivateUsage]
    return inspector.start(world.consent_id, RUN)


def test_consent_is_asked_before_every_look(world: CodeWorld) -> None:
    with quiet(world) as code:
        code.listing("")
        world.now += timedelta(days=8)
        with pytest.raises(CodeRefused):
            code.read("src/app.py", 1, None)
        assert world.left() == []


def test_the_owner_can_approve_other_code_but_not_with_this_copy(world: CodeWorld) -> None:
    newer = commit(world.repository, {"src/app.py": "new = 1\n"})
    with quiet(world) as code:
        scope = world.scope.model_copy(update={"commit": newer}).model_dump(mode="json")
        world.consent.edit(world.consent_id, {"code_scope": scope}, OWNER, "newer code")
        for kind, by in (("owner", OWNER), ("security", LEAD), ("code_sharing", LEAD)):
            if world.consent.get(world.consent_id).state != "active":
                world.consent.approve(world.consent_id, kind, by)  # pyright: ignore[reportArgumentType]
        with pytest.raises(CodeRefused):
            code.read("src/app.py", 1, None)
        assert world.left() == []


def test_a_copy_that_was_left_behind_is_deleted_later(world: CodeWorld) -> None:
    """If a program is killed, nobody deletes its copy. The next start or clean-up does."""
    reading, end = multiprocessing.get_context("fork").Pipe(duplex=False)
    child = multiprocessing.get_context("fork").Process(target=_until_killed, args=(world, end))
    child.start()
    assert reading.poll(20) and reading.recv() == "open"
    assert world.left() == [RUN, f"{RUN}.lock"]
    assert world.inspector().clean_up() == 0, "another program still reads it"
    child.kill()
    child.join()
    assert world.left() == [RUN, f"{RUN}.lock"]
    assert world.inspector().clean_up() == 1 and world.left() == []
    last = world.inspector().history(RUN)[-1]
    assert last.action == "delete" and "cut off" in last.reason
    record = world.inspector().record(RUN)
    assert record and record.deleted_at and world.inspector().clean_up() == 0


def _until_killed(world: CodeWorld, end: Connection) -> None:
    with world.start():
        end.send("open")
        time.sleep(60)


def test_a_copy_that_cant_be_deleted_is_reported_and_tried_again(
    world: CodeWorld, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def refuse(_: Path) -> bool:
        raise InspectionError("the disk says no")

    code = world.start()
    with monkeypatch.context() as patched:
        patched.setattr(snapshot, "remove", refuse)
        with pytest.raises(InspectionError):
            code.close("the check is over")
    with pytest.raises(CodeRefused):
        code.read("src/app.py", 1, None)
    record = world.inspector().record(RUN)
    assert record and record.deleted_at is None and "couldn't be deleted" in caplog.text
    del code  # the program ends, and with it its lock
    assert world.inspector().clean_up() == 1 and world.left() == []


# Records and leads


def test_records_hold_no_code_and_no_value_of_a_secret(world: CodeWorld) -> None:
    with world.start(look=spots) as code:
        code.report("RBAC-05", "src/app.py", 3, f"it has password = '{SECRET}' in it", "")
        assert SECRET not in code.read("src/mail.py", 1, None)
        assert MARK in code.read("src/mail.py", 1, None)
    files = [p for p in world.folder.iterdir() if p.is_file() and p.name.startswith("code.db")]
    assert files
    for one in files:
        assert SECRET.encode() not in one.read_bytes(), one.name
        assert b"def read_note" not in one.read_bytes()


def test_a_lead_of_the_ai_is_kept_but_checked(world: CodeWorld) -> None:
    with world.start(look=spots) as code:
        assert code.report("RBAC-06", "src/app.py", 7, "role only", "GET /made-up").startswith(
            "Kept as L-3. Carry out RBAC-06 on GET /notes/{note_id}."
        )
        assert code.report("RBAC-06", "src/app.py", 7, "again", "").startswith("This lead is known")
        assert "GET /mail" in code.report("RBAC-06", "src/mail.py", 1, "x", "GET /mail")
        wrong = (("RBAC-99", "src/app.py", 1), ("RBAC-01", "src/app.py", 999),
                 ("RBAC-01", "secret_plans/a.py", 1), ("RBAC-01", "../x", 1))  # fmt: skip
        for entry, file, line in wrong:
            with pytest.raises(CodeRefused):
                code.report(entry, file, line, "odd", "")
        assert [one.partition(" (")[0] for one in code.leads("RBAC-06")] == [
            "L-3 RBAC-06 src/app.py:7", "L-4 RBAC-06 src/mail.py:1",
        ]  # fmt: skip
        assert code.lead_pages("RBAC-06") == {"GET /notes/{}", "GET /mail"}
        assert code.leads("JWT-01") == () and code.lead_pages("JWT-01") == frozenset()
    record = world.inspector().record(RUN)
    assert record and [one.source for one in record.leads] == ["rule", "rule", "ai", "ai"]


def test_proofs_confirm_leads_and_the_rest_takes_no_points(
    world: CodeWorld, tmp_path: Path
) -> None:
    desk = Desk(ClinicWorld(tmp_path / "live", "RBAC-01"))
    desk.replayer = Scripted()
    project = world.consent.get(world.consent_id).details.project
    job = desk.world.job(app=project, allowed=desk.allowed)
    ledger = desk.world.ledger()
    ledger.start(job.run_id, ("RBAC-01",), "x")
    ledger.add_candidate(job.run_id, claim("GET /notes/{id}"))
    desk.service.collect(ledger, job.run_id, project, versions())
    with world.start(look=spots):
        pass
    before = world.inspector().settle(RUN, desk.service)
    assert [one.status for one in before.leads] == ["needs_review", "needs_review"]
    [finding] = desk.service.findings(project)
    assert finding.code == (), "a claim without a proof links nothing"
    [finding] = asyncio.run(desk.service.prove(job, desk.replayer, versions()))
    record = world.inspector().settle(RUN, desk.service)
    assert [one.status for one in record.leads] == ["confirmed", "needs_review"]
    [place] = desk.service.get(finding.id).code
    assert (place.file, place.line, place.commit) == ("src/app.py", 7, world.commit)
    steps = len(world.inspector().history(RUN))
    assert world.inspector().settle(RUN, desk.service) == record, "a second time changes nothing"
    assert len(world.inspector().history(RUN)) == steps
    [seen] = world.inspector().seen_only(RUN, lambda _entry: "high")
    assert (seen.id, seen.state, seen.code_only) == ("L-2", "unproven", True)
    desk.service.confirm(finding.id, REVIEWER)
    assert world.inspector().settle(RUN, desk.service) == record


def test_a_run_without_code_has_no_leads(world: CodeWorld) -> None:
    assert world.inspector().seen_only("R-9", lambda _entry: "high") == []
    with pytest.raises(InspectionError, match="no code was inspected"):
        world.inspector().settle("R-9", Desk(JwtWorld(world.folder / "x", "JWT-01")).service)


def test_records_are_forgotten_when_their_time_is_over(world: CodeWorld) -> None:
    for run in (RUN, "R-2"):
        with world.start(run, look=spots):
            pass
    assert world.inspector().forget({RUN}) > 0
    assert world.inspector().record(RUN) is None and world.inspector().record("R-2")
    assert world.inspector().forget({RUN}) == 0
    assert b"No check." in (world.folder / "code.db").read_bytes()
    world.inspector().forget({"R-2"})
    assert b"No check." not in (world.folder / "code.db").read_bytes()


# The project's own code


def test_no_code_of_the_project_is_ever_run(tmp_path: Path) -> None:
    """With the real scanner, and with every file that some tool likes to run by itself."""
    ran = tmp_path / "ran"
    evil = f"import pathlib\npathlib.Path({str(ran)!r}).write_text('ran')\n"
    names = ("conftest.py", "setup.py", "sitecustomize.py", "usercustomize.py", "__init__.py",
             "json.py", "semgrep.py", "site-packages/evil.pth", ".semgrep/x.py")  # fmt: skip
    files: dict[str, str | bytes] = {f"src/{name}": evil for name in names}
    files |= {"src/Makefile": f"all:\n\ttouch {ran}\n", "src/.semgrep.yml": "rules: []\n",
              "src/pyproject.toml": '[build-system]\nrequires = ["evil"]\n'}  # fmt: skip
    with CodeWorld(tmp_path, files).start(look=scan) as code:
        assert "pathlib" in code.read("src/conftest.py", 1, None)
    assert not ran.exists()
