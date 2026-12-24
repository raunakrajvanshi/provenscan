"""The rules of the desk, with claims and replays that the test decides."""

import asyncio
import sqlite3
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from provenscan.consent.store import Store, TamperedError
from provenscan.core.planner import CandidateFinding, Ledger, RunError
from provenscan.core.recipe import ProofRecipe
from provenscan.core.runner import RunJob, TesterPack
from provenscan.findings.models import CodePlace, Finding, FindingError, cause_of
from provenscan.findings.replay import Replay
from provenscan.findings.service import FindingsService
from tests import library_world
from tests.findings_world import REVIEWER, Scripted, claim, versions

GONE, UNCLEAR = Replay("gone", "refused"), Replay("unclear", "the product didn't answer")
HELD = Replay("held", "permission is expired")
NOTE, LIST = "GET /notes/{id}", "GET /lists/{id}"


class Office:
    def __init__(self, folder: Path) -> None:
        self.ledger = Ledger(None)
        self.path = folder / "findings.db"
        self.service = FindingsService(
            Store(self.path, about="findings"), library_world.catalogue("RBAC-01", "JWT-07")
        )

    def collect(self, *claims: CandidateFinding, run: str = "R-1", project: str = "p") -> None:
        for one in claims:
            self.ledger.add_candidate(run, one)
        self.service.collect(self.ledger, run, project, versions())

    @staticmethod
    def job(project: str = "p", why_not: str = "") -> RunJob:
        async def ask(_: Any) -> Any:  # noqa: ANN401
            raise AssertionError("nothing may be sent here")

        async def allowed() -> str:
            return why_not

        pack = TesterPack(openapi={"paths": {}}, permissions={}, accounts=[])
        return RunJob("R-2", project, "http://app", pack, (), ask, allowed=allowed)

    def prove(self, says: dict[str, Replay] | None = None, *, again: bool = False) -> list[Finding]:
        done = self.service.prove(self.job(), Scripted(says), versions(), again=again)
        return asyncio.run(done)

    def retest(self, finding: Finding, says: dict[str, Replay], **job: str) -> Finding:
        done = self.service.retest(
            finding.id, self.job(**job), Scripted(says), versions("2.0")
        )  # fmt: skip
        return asyncio.run(done)

    def confirmed(self, *claims: CandidateFinding) -> Finding:
        self.collect(*(claims or (claim(),)))
        [finding] = self.prove()
        return self.service.confirm(finding.id, REVIEWER)

    @property
    def only(self) -> Finding:
        [finding] = self.service.findings("p")
        return finding


@pytest.fixture
def office(tmp_path: Path) -> Office:
    return Office(tmp_path)


# Claims


def test_a_claim_starts_with_the_catalogues_severity(office: Office) -> None:
    office.collect(claim())
    entry = library_world.catalogue("RBAC-01").get("RBAC-01")
    assert (office.only.state, office.only.severity) == ("candidate", entry.severity)
    assert office.only.proofs[0].versions == versions()


def test_collecting_again_changes_nothing(office: Office) -> None:
    office.collect(claim(), claim(LIST, code=False))
    before = office.service.findings("p")
    office.service.collect(office.ledger, "R-1", "p", versions())
    assert office.service.findings("p") == before


def test_the_ais_word_is_never_proven(office: Office) -> None:
    office.collect(claim(code=False))
    assert office.prove(again=True)[0].state == "unproven"
    assert "only the AI" in office.only.proofs[0].reason


def test_a_rule_that_the_ai_chose_is_never_proven(office: Office) -> None:
    office.collect(claim(proven=False))
    assert office.prove(again=True)[0].state == "unproven"
    assert "the AI's reading" in office.only.proofs[0].reason


def test_the_ais_word_adds_nothing_to_a_proof_of_code(office: Office) -> None:
    office.collect(claim("GET /notes/{note}", code=False), claim())
    assert len(office.only.proofs) == 1 and office.only.proofs[0].recipe


def test_the_same_cause_is_one_finding(office: Office) -> None:
    office.collect(claim(), claim("DELETE /notes/{note}"), claim(LIST))
    assert [len(one.proofs) for one in office.service.findings("p")] == [2, 1]
    both = [claim(f"GET /{n}", "JWT-07") for n in range(3)]
    office.collect(*both, project="q")
    [finding] = [f for f in office.service.findings("q") if f.entry_id == "JWT-07"]
    assert finding.endpoints == ("GET /0", "GET /1", "GET /2")


def test_causes() -> None:
    assert cause_of("RBAC-01", "GET /a/{x}") == cause_of("RBAC-01", "PUT /a/{y}") == "/a/{}"
    assert cause_of("JWT-01", "GET /a") == cause_of("JWT-01", "GET /b")
    assert cause_of("RBAC-08", "GET /a") == cause_of("RBAC-08", "GET /b")


def test_projects_are_kept_apart(office: Office) -> None:
    office.collect(claim())
    office.collect(claim(), run="R-9", project="q")
    assert office.only.project == "p" and len(office.service.findings("q")) == 1


# Proofs


def test_a_held_replay_stays_pending_and_a_failed_one_does_not(office: Office) -> None:
    office.collect(claim(), claim(LIST))
    first, second = office.prove({NOTE: HELD, LIST: UNCLEAR})
    assert (first.state, second.state) == ("candidate", "unproven")
    assert first.proofs[0].reason == HELD.reason
    first, second = office.prove()
    assert (first.state, second.state) == ("proven", "unproven")
    assert office.prove(again=True)[1].state == "proven"


def test_a_finding_that_changes_during_a_replay_is_not_overwritten(office: Office) -> None:
    finding = office.confirmed()

    class Meddler(Scripted):
        async def retest(self, job: RunJob, recipe: ProofRecipe) -> Replay:
            office.service.set_severity(finding.id, "low", REVIEWER, "less serious")
            return GONE

    done = office.service.retest(finding.id, office.job(), Meddler(), versions("2"))
    with pytest.raises(FindingError, match="changed during the retest"):
        asyncio.run(done)
    assert (office.only.state, office.only.severity) == ("confirmed", "low")


def test_two_replays_at_once_count_once(office: Office) -> None:
    office.collect(claim())

    class Second(Scripted):
        async def prove(self, job: RunJob, recipe: ProofRecipe, worked: int = 0) -> Replay:
            await office.service.prove(office.job(), Scripted(), versions())
            return UNCLEAR

    with pytest.raises(FindingError, match="changed during the replay"):
        asyncio.run(office.service.prove(office.job(), Second(), versions()))
    assert office.only.state == "proven"


def test_the_same_run_does_not_undo_a_failed_replay(office: Office) -> None:
    office.collect(claim())
    office.prove({NOTE: UNCLEAR})
    office.service.collect(office.ledger, "R-1", "p", versions())
    assert office.only.state == "unproven"


# Reviews


def test_a_review_needs_a_proof(office: Office) -> None:
    office.collect(claim())
    with pytest.raises(FindingError, match="is candidate"):
        office.service.confirm(office.only.id, REVIEWER)
    office.prove({NOTE: UNCLEAR})
    with pytest.raises(FindingError, match="is unproven"):
        office.service.confirm(office.only.id, REVIEWER)


def test_names_and_reasons_are_needed(office: Office) -> None:
    office.collect(claim())
    [finding] = office.prove()
    service, name = office.service, finding.id
    tries: list[Callable[[], object]] = [
        lambda: service.confirm(name, "  "),
        lambda: service.confirm(name, REVIEWER, severity="low"),
        lambda: service.reject(name, REVIEWER, " "),
        lambda: service.reject(name, "", "wrong"),
        lambda: service.set_severity(name, "low", REVIEWER, ""),
    ]
    for attempt in tries:
        with pytest.raises(FindingError, match="needed|needs a reason"):
            attempt()
    assert office.only.state == "proven" and office.only == finding


def test_every_decision_is_kept(office: Office) -> None:
    finding = office.confirmed()
    office.service.set_severity(finding.id, "low", REVIEWER, "only test data")
    office.service.reject(finding.id, "Sam", "it's meant to be public")
    with pytest.raises(FindingError, match="rejected before"):
        office.service.confirm(finding.id, REVIEWER)
    last = office.service.confirm(finding.id, REVIEWER, reason="the owner says it isn't")
    assert (last.state, last.severity, last.reviewer) == ("confirmed", "low", REVIEWER)
    assert [(e.by, e.action) for e in office.service.history(finding.id)] == [
        ("code", "collect"), ("code", "replay"), (REVIEWER, "confirm"),
        (REVIEWER, "severity low"), ("Sam", "reject"), (REVIEWER, "confirm"),
    ]  # fmt: skip


def test_a_design_risk_needs_a_severity(office: Office) -> None:
    office.collect(claim("GET /me", "JWT-07", design_risk=True))
    [finding] = office.prove()
    with pytest.raises(FindingError, match="give a severity"):
        office.service.confirm(finding.id, REVIEWER)
    done = office.service.confirm(finding.id, REVIEWER, severity="low", reason="short tokens")
    assert (done.state, done.severity, done.starting_severity) == ("confirmed", "low", "medium")


def test_merging_and_splitting(office: Office) -> None:
    office.collect(claim(), claim(LIST))
    one, two = office.prove()
    service = office.service
    service.set_severity(one.id, "low", REVIEWER, "only names")
    service.set_severity(two.id, "critical", REVIEWER, "it has health data")
    whole = service.merge(one.id, two.id, REVIEWER, "the same function")
    assert office.only == whole and whole.severity == "critical" and len(whole.endpoints) == 2
    assert service.get(two.id).into == one.id
    office.collect(claim("PUT /lists/{id}"), run="R-3")
    assert len(office.only.proofs) == 3  # the merge counts for later runs too
    office.prove()
    new = service.split(one.id, [LIST], REVIEWER, "another function after all")
    assert new.endpoints == (LIST,) and new.state == "proven"
    office.collect(claim(LIST, case="another account"), run="R-4")
    assert len(service.get(new.id).proofs) == 2


def test_a_merge_keeps_the_places_in_the_code(office: Office) -> None:
    office.collect(claim(), claim(LIST))
    one, two = office.prove()
    first, second = (CodePlace(file="src/a.py", line=n, commit="a" * 40) for n in (3, 9))
    office.service.link_code(one.id, [first], "code")
    office.service.link_code(two.id, [first, second], "code")
    assert office.service.merge(one.id, two.id, REVIEWER, "why").code == (first, second)


def test_what_cannot_be_merged_or_split(office: Office) -> None:
    office.collect(claim(), claim(LIST), claim("GET /me", "JWT-07"))
    office.collect(claim(), run="R-9", project="q")
    one, two, three = office.prove()
    service, [other] = office.service, office.service.findings("q")
    for name in (three.id, other.id):
        with pytest.raises(FindingError, match="same project and the same test"):
            service.merge(one.id, name, REVIEWER, "why")
    service.confirm(two.id, REVIEWER)
    for name, words in ((one.id, "same finding"), (two.id, "one is proven")):
        with pytest.raises(FindingError, match=words):
            service.merge(one.id, name, REVIEWER, "why")
    with pytest.raises(FindingError, match="both parts"):
        service.split(one.id, [NOTE], REVIEWER, "why")
    with pytest.raises(FindingError, match="doesn't have"):
        service.split(one.id, ["GET /else"], REVIEWER, "why")


def test_forgetting_one_project_keeps_the_others(office: Office) -> None:
    office.collect(claim())
    office.collect(claim(), run="R-9", project="q")
    [other] = office.service.findings("q")
    assert office.service.forget({"R-1"}, "p") > 0
    assert office.service.findings("p") == [] and office.service.findings("q") == [other]


# Retests and later runs


def test_fixed_needs_a_clear_no_everywhere(office: Office) -> None:
    finding = office.confirmed(claim(), claim("DELETE /notes/{id}"))
    assert office.retest(finding, {NOTE: GONE, "DELETE /notes/{id}": UNCLEAR}).state == "confirmed"
    assert office.retest(finding, {NOTE: GONE}).endpoints == ("DELETE /notes/{id}",)
    other_half = office.retest(finding, {NOTE: HELD, "DELETE /notes/{id}": GONE})
    assert (other_half.state, other_half.endpoints) == ("confirmed", (NOTE,))
    everything = {NOTE: GONE, "DELETE /notes/{id}": GONE}
    fixed = office.retest(finding, everything)
    assert fixed.state == "fixed" and len(fixed.endpoints) == 2
    assert office.retest(finding, {NOTE: UNCLEAR, "DELETE /notes/{id}": HELD}).state == "fixed"
    assert office.retest(finding, everything | {NOTE: Replay("works", "read")}).state == "confirmed"


def test_what_a_retest_needs(office: Office) -> None:
    office.collect(claim())
    [finding] = office.prove()
    with pytest.raises(FindingError, match="only a confirmed"):
        office.retest(finding, {})
    office.service.confirm(finding.id, REVIEWER)
    with pytest.raises(FindingError, match="isn't allowed: permission is expired"):
        office.retest(finding, {}, why_not="permission is expired")
    with pytest.raises(FindingError, match="another project"):
        office.retest(finding, {}, project="q")
    unnamed = office.service.retest(finding.id, office.job(), Scripted(), versions(" "))
    with pytest.raises(FindingError, match="which version"):
        asyncio.run(unnamed)


def test_a_later_run_reopens_a_fixed_finding(office: Office) -> None:
    finding = office.confirmed()
    office.retest(finding, {NOTE: GONE})
    office.collect(claim(), run="R-5")
    assert office.only.state == "fixed"  # a claim alone changes nothing
    with pytest.raises(FindingError, match="no proof that can be repeated"):
        office.retest(finding, {NOTE: GONE})
    assert office.prove({NOTE: GONE})[0].state == "fixed"
    assert office.retest(finding, {NOTE: GONE}).state == "fixed"  # and it can still be retested
    office.collect(claim(), run="R-6")
    assert office.prove()[0].state == "confirmed"
    assert office.service.history(finding.id)[-1].action == "reopened"


def test_a_rejected_finding_stays_rejected_unless_it_is_somewhere_new(office: Office) -> None:
    office.collect(claim())
    [finding] = office.prove()
    office.service.reject(finding.id, REVIEWER, "meant to be public")
    office.collect(claim(), claim(case="another account"), run="R-5")
    assert office.prove()[0].state == "rejected"
    office.collect(claim("DELETE /notes/{id}"), run="R-6")
    assert office.prove()[0].state == "proven"


# The draft


def test_a_report_is_a_draft_until_everything_is_decided(office: Office) -> None:
    ledger, service = office.ledger, office.service
    ledger.start("R-1", ["RBAC-01", "JWT-07"], "x")
    office.collect(claim())

    def notes() -> str:
        return "\n".join(service.waiting("p", ledger, "R-1"))

    assert "must still be repeated" in notes() and "RBAC-01 isn't finished" in notes()
    ledger.finish("R-1", "RBAC-01", "completed", "done")
    ledger.finish("R-1", "JWT-07", "not_applicable", "no sign-out")
    office.prove()
    assert "needs a review" in notes() and '"not applicable" is right' in notes()
    service.confirm(office.only.id, REVIEWER)
    with pytest.raises(RunError, match="name and a reason"):
        service.decide_test(ledger, "R-1", "JWT-07", accept=True, by="", reason="x")
    ledger.review("R-1", "JWT-07", accept=True, by="someone", reason="around the desk")
    assert "not applicable" in notes()  # only a sealed decision counts
    service.decide_test(ledger, "R-1", "JWT-07", accept=False, by=REVIEWER, reason="it applies")
    assert notes() == ""
    assert service.waiting("p", ledger, "R-0") == ["there is no run with ID R-0"]


# What can't be written or read


def test_an_altered_record_is_noticed(office: Office) -> None:
    office.confirmed()
    with sqlite3.connect(office.path) as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET body = replace(body, 'confirmed', 'rejected')")
    with pytest.raises(TamperedError, match="findings history was altered"):
        office.service.findings("p")


@pytest.mark.parametrize(
    "change",
    [{"reviewer": ""}, {"state": "fixed", "reviewer": " "}, {"proofs": ()}],
)
def test_impossible_records(office: Office, change: dict[str, Any]) -> None:
    finding = office.confirmed()
    with pytest.raises(ValidationError):
        Finding.model_validate(finding.model_dump() | change)
    for part in ({"worked": 1}, {"evidence": ""}, {"recipe": None}):
        proof = finding.proofs[0].model_dump() | part
        with pytest.raises(ValidationError, match="two replays"):
            Finding.model_validate(finding.model_dump() | {"proofs": [proof]})


RESULTS = st.sampled_from([Replay("works", "read", worked=2), GONE, UNCLEAR, HELD])
STEPS = st.one_of(
    st.tuples(st.just("prove"), RESULTS), st.tuples(st.just("retest"), RESULTS),
    st.tuples(st.sampled_from(["confirm", "reject", "claim"]), st.just(HELD)),
)  # fmt: skip


@settings(max_examples=60, deadline=None)
@given(steps=st.lists(STEPS, max_size=12))
def test_no_order_of_events_breaks_the_rules(
    tmp_path_factory: pytest.TempPathFactory, steps: list[tuple[str, Replay]]
) -> None:
    office = Office(tmp_path_factory.mktemp("office"))
    office.collect(claim())
    state = office.only.state
    for number, (step, replay) in enumerate(steps):
        try:
            if step == "prove":
                office.prove({NOTE: replay}, again=True)
            elif step == "retest":
                office.retest(office.only, {NOTE: replay})
            elif step == "claim":
                office.collect(claim(), run=f"R-{number + 10}")
            elif step == "confirm":
                office.service.confirm(office.only.id, REVIEWER, reason="because")
            else:
                office.service.reject(office.only.id, REVIEWER, "because")
        except FindingError:
            assert office.only.state == state
        new = office.only.state
        if new == "proven" and state != "proven":  # P1
            assert step == "prove" and replay.outcome == "works"
        if new == "confirmed" and state != "confirmed":  # P2
            assert step == "confirm" or (state == "fixed" and replay.outcome == "works")
        if new == "fixed" and state != "fixed":  # P3
            assert step == "retest" and replay.outcome == "gone"
        state = new


def test_claims_that_nobody_collected_still_wait(tmp_path: Path) -> None:
    """Otherwise a run full of problems could look finished."""
    service = FindingsService(Store(tmp_path / "findings.db"), library_world.catalogue("RBAC-01"))
    ledger = Ledger(None)
    ledger.start("R-1", ["RBAC-01"], "x")
    ledger.finish("R-1", "RBAC-01", "completed", "done")
    note = "RBAC-01 at GET /notes/{id} was claimed, but not collected"
    for one in (claim(), claim(code=False)):
        ledger.add_candidate("R-1", one)
        assert note in service.waiting("clinic", ledger, "R-1")
    service.collect(ledger, "R-1", "clinic", versions())
    assert not any("not collected" in one for one in service.waiting("clinic", ledger, "R-1"))
    assert note in service.waiting("another project", ledger, "R-1")
    ledger.add_candidate("R-1", claim("PATCH /notes/{id}"))  # another endpoint of a known finding
    assert any("PATCH /notes/{id} was claimed, but not collected" in one
               for one in service.waiting("clinic", ledger, "R-1"))  # fmt: skip
