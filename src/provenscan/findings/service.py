"""Findings of each project: claims come in, code repeats them, and a person decides."""

import uuid
from collections.abc import Callable, Collection, Iterable
from datetime import UTC, datetime
from typing import Any, Protocol

from pydantic import BaseModel

from provenscan.consent.store import Entry, History, Store
from provenscan.core.planner import CandidateFinding, Job, Ledger
from provenscan.core.runner import RunJob
from provenscan.findings.models import (
    SEVERITIES,
    CodePlace,
    Evidence,
    Finding,
    FindingError,
    Proof,
    Severity,
    Versions,
    cause_of,
    settle,
    shape,
)
from provenscan.findings.replay import Replay, Replayer, consent_missing
from provenscan.library.catalogue import CatalogueEntry

CONFIRMED = "confirmed as proven"
"""The reason of a confirmation without words of its own."""
_ONLY_AI = "only the AI reported this, and none of our checks can repeat it"
_AI_PLACED = "it rests on the AI's reading of the product, which code can't confirm"
_BACK = {
    ("confirmed", "fixed"): "fixed", ("fixed", "confirmed"): "reopened",
    ("fixed", "proven"): "reopened",
}  # fmt: skip
_DECIDED = ("proven", "confirmed", "rejected")


class Entries(Protocol):
    def get(self, entry_id: str) -> CatalogueEntry: ...


class FindingsService:
    def __init__(
        self, store: Store, library: Entries | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:  # fmt: skip
        self._store, self._library, self._clock = store, library, clock

    # Reading and saving

    @staticmethod
    def _find(history: History, finding_id: str) -> Finding:
        entry = history.latest(finding_id) if finding_id.startswith("F-") else None
        if not entry:
            raise FindingError(f"there is no finding with ID {finding_id}")
        return Finding.model_validate(entry.body)

    @staticmethod
    def _all(history: History, project: str) -> list[Finding]:
        found = [Finding.model_validate(entry.body) for name, entry in history.newest().items()
                 if name.startswith("F-")]  # fmt: skip
        return [one for one in found if one.project == project and one.state != "merged"]

    def _save(
        self, history: History, finding: Finding, by: str, action: str, reason: str
    ) -> Finding:
        if not by.strip():
            raise FindingError("a name is needed")
        if not reason.strip():
            raise FindingError("a reason is needed")
        # `model_copy` doesn't check anything, so look at the whole record again.
        finding = Finding.model_validate(finding.model_dump())
        self._append(history, finding.id, by.strip(), action, reason.strip(), finding)
        return finding

    def _append(
        self, history: History, name: str, by: str, action: str, reason: str, body: BaseModel
    ) -> None:
        history.append(name, self._clock(), by, action, reason, body.model_dump(mode="json"))

    def get(self, finding_id: str) -> Finding:
        with self._store.open() as history:
            return self._find(history, finding_id)

    def findings(self, project: str) -> list[Finding]:
        with self._store.open() as history:
            return self._all(history, project)

    def history(self, finding_id: str) -> list[Entry]:
        with self._store.open() as history:
            self._find(history, finding_id)
            return history.entries(finding_id)

    def decisions(self, project: str) -> list[Entry]:
        """Everything that people changed about this project's findings. Learning uses this."""
        with self._store.open() as history:
            return [entry for name in history.newest() if name.startswith("F-")
                    for entry in history.entries(name)
                    if entry.by != "code" and entry.body["project"] == project]  # fmt: skip

    def evidence(self, evidence_id: str) -> Evidence:
        with self._store.open() as history:
            entry = history.latest(evidence_id) if evidence_id.startswith("E-") else None
            if not entry:
                raise FindingError(f"there is no evidence with ID {evidence_id}")
            return Evidence.model_validate(entry.body)

    # Claims

    def collect(
        self, ledger: Ledger, run_id: str, project: str, versions: Versions
    ) -> list[Finding]:
        """Take in what a run claims. Nothing is proven by this. It may be called again."""
        if self._library is None:
            raise FindingError("the library is needed for the starting severity")
        changed: dict[str, Finding] = {}
        # What code can repeat comes first, so that the AI's word for the same thing adds nothing.
        claims = sorted(ledger.candidates(run_id), key=lambda one: one.recipe is None)
        with self._store.open() as history:
            known = {one.id: one for one in self._all(history, project)}
            for claim in claims:
                old = _home(known.values(), claim)
                new = _add(old, claim, run_id, versions) if old else self._new(
                    claim, run_id, project, versions, self._library
                )  # fmt: skip
                if new != old:
                    known[new.id] = changed[new.id] = settle(new)
            for finding in changed.values():
                self._save(history, finding, "code", "collect", f"claimed in run {run_id}")
        return list(changed.values())

    def _new(
        self, claim: CandidateFinding, run_id: str, project: str, versions: Versions,
        library: Entries,
    ) -> Finding:  # fmt: skip
        severity = library.get(claim.entry_id).severity
        return Finding(
            id=f"F-{uuid.uuid4().hex[:10]}", project=project, entry_id=claim.entry_id,
            causes=(cause_of(claim.entry_id, claim.endpoint),), starting_severity=severity,
            severity=severity, design_risk=claim.design_risk, found_at=self._clock(),
            proofs=(_proof(claim, run_id, versions),),
        )  # fmt: skip

    # Repeating

    async def prove(
        self, job: RunJob, replayer: Replayer, versions: Versions, *, again: bool = False
    ) -> list[Finding]:
        """Repeat every claim that waits, and with `again` also those that failed before."""
        wanted = ("waiting", "unproven") if again else ("waiting",)
        for finding in self.findings(job.app):
            for proof in finding.proofs:
                if proof.outcome not in wanted or not proof.recipe or proof.reason == _AI_PLACED:
                    continue
                replay = await replayer.prove(job, proof.recipe, proof.worked)
                # A fixed problem that was claimed again, but isn't there, is still fixed.
                failed = (
                    "gone" if finding.state == "fixed" and _seen(finding, proof) else "unproven"
                )
                outcome = {"works": "proven", "held": proof.outcome}.get(replay.outcome, failed)
                worked = 2 if outcome == "gone" else replay.worked  # it had worked before
                done = proof.model_copy(
                    update={"outcome": outcome, "reason": replay.reason, "worked": worked}
                )
                self._record(finding.id, proof, done, replay, job.run_id, versions)
        return self.findings(job.app)

    def _record(
        self, finding_id: str, before: Proof, after: Proof, replay: Replay, run_id: str,
        versions: Versions,
    ) -> Finding:  # fmt: skip
        """Save one replay. If the proof was changed or moved meanwhile, nothing is saved."""
        with self._store.open() as history:
            finding = self._find(history, finding_id)
            if before not in finding.proofs or finding.state == "merged":
                raise FindingError(f"{finding_id} was changed during the replay, so repeat it")
            after = after.model_copy(
                update={"evidence": self._keep(history, replay, run_id, versions)}
            )
            proofs = tuple(after if one == before else one for one in finding.proofs)
            old, finding = finding, settle(finding.model_copy(update={"proofs": proofs}))
            action = _BACK.get((old.state, finding.state), "replay")
            reason = f"{after.endpoint}: {replay.outcome}, {replay.reason}"
            return self._save(history, finding, "code", action, reason)

    def _keep(self, history: History, replay: Replay, run_id: str, versions: Versions) -> str:
        name = f"E-{uuid.uuid4().hex[:10]}"
        evidence = Evidence(
            run_id=run_id, at=self._clock(), accounts=replay.accounts, versions=versions,
            outcome=replay.outcome, reason=replay.reason, exchanges=replay.exchanges,
            left_out=replay.left_out,
        )  # fmt: skip
        self._append(history, name, "code", "evidence", replay.outcome, evidence)
        return name

    async def retest(
        self, finding_id: str, job: RunJob, replayer: Replayer, versions: Versions
    ) -> Finding:
        """Is it gone in this version? Only a clear no for every proof makes it fixed."""
        finding = self.get(finding_id)
        if finding.state not in ("confirmed", "fixed"):
            raise FindingError(f"only a confirmed finding can be retested, not a {finding.state}")
        if job.app != finding.project:
            raise FindingError("this finding belongs to another project")
        if not versions.product.strip():
            raise FindingError("say which version of the product this is")
        if why_not := await consent_missing(job):
            raise FindingError(f"testing isn't allowed: {why_not}")
        tried = [one for one in finding.proofs if one.recipe and one.outcome in ("proven", "gone")]
        if not tried:
            raise FindingError("there is no proof that can be repeated")
        replays = [await replayer.retest(job, one.recipe) for one in tried if one.recipe]
        with self._store.open() as history:
            if self._find(history, finding_id) != finding:
                raise FindingError(f"{finding_id} was changed during the retest, so repeat it")
            done = {
                one.key: one.model_copy(update=_after_retest(finding, replay)
                    | {"evidence": self._keep(history, replay, job.run_id, versions)})
                for one, replay in zip(tried, replays, strict=True)
            }  # fmt: skip
            proofs = tuple(done.get(one.key, one) for one in finding.proofs)
            new = finding.model_copy(update={"proofs": proofs})
            if all(replay.outcome == "gone" for replay in replays):
                new = new.model_copy(update={"state": "fixed"})
            elif any(one.outcome == "proven" for one in proofs):
                new = settle(new)
            action = _BACK.get((finding.state, new.state), "retest")
            results = "; ".join(f"{one.endpoint}: {replay.outcome}, {replay.reason}"
                                for one, replay in zip(tried, replays, strict=True))  # fmt: skip
            return self._save(
                history, new, "code", action, f"version {versions.product}: {results}"
            )

    # A person decides

    def _decide(
        self, finding_id: str, by: str, action: str, reason: str,
        change: Callable[[Finding], Finding],
    ) -> Finding:  # fmt: skip
        with self._store.open() as history:
            finding = self._find(history, finding_id)
            if finding.state not in _DECIDED:
                raise FindingError(f"{finding_id} is {finding.state}, so it can't be reviewed")
            return self._save(history, change(finding), by, action, reason)

    def confirm(
        self, finding_id: str, by: str, *, severity: Severity | None = None, reason: str = ""
    ) -> Finding:
        def change(finding: Finding) -> Finding:
            if severity and not reason.strip():
                raise FindingError("a change of severity needs a reason")
            if finding.design_risk and not (severity or finding.rated):
                raise FindingError("the documents describe this, so give a severity and a reason")
            if finding.state == "rejected" and not reason.strip():
                raise FindingError("it was rejected before, so give a reason")
            new = _reviewed(finding, by, reason)
            rating = {"severity": severity, "rated": True} if severity else {}
            return new.model_copy(update={"state": "confirmed", **rating})

        return self._decide(finding_id, by, "confirm", reason or CONFIRMED, change)

    def reject(self, finding_id: str, by: str, reason: str) -> Finding:
        return self._decide(
            finding_id, by, "reject", reason,
            lambda finding: _reviewed(finding, by, reason).model_copy(update={"state": "rejected"}),
        )  # fmt: skip

    def set_severity(self, finding_id: str, severity: Severity, by: str, reason: str) -> Finding:
        def change(finding: Finding) -> Finding:
            return finding.model_copy(update={"severity": severity, "rated": True})

        return self._decide(finding_id, by, f"severity {severity}", reason, change)

    def merge(self, finding_id: str, other_id: str, by: str, reason: str) -> Finding:
        """They have one cause after all. The first one stays, with every endpoint of both."""
        with self._store.open() as history:
            one, two = self._find(history, finding_id), self._find(history, other_id)
            if one.id == two.id:
                raise FindingError("these are the same finding")
            if (one.project, one.entry_id) != (two.project, two.entry_id):
                raise FindingError("only findings of the same project and the same test can merge")
            if one.state != two.state or one.state not in _DECIDED:
                raise FindingError(f"one is {one.state} and the other is {two.state}")
            worst = min(one.severity, two.severity, key=SEVERITIES.index)
            whole = one.model_copy(update={
                "proofs": (*one.proofs, *two.proofs), "severity": worst,
                "causes": tuple(dict.fromkeys((*one.causes, *two.causes))),
                "reviewed": tuple(dict.fromkeys((*one.reviewed, *two.reviewed))),
                "design_risk": one.design_risk or two.design_risk,
                "rated": one.rated and two.rated,
                "code": tuple(dict.fromkeys((*one.code, *two.code))),
            })  # fmt: skip
            gone = two.model_copy(update={"state": "merged", "into": one.id})
            self._save(history, gone, by, "merge", reason)
            return self._save(history, whole, by, f"merge {two.id}", reason)

    def split(self, finding_id: str, endpoints: Collection[str], by: str, reason: str) -> Finding:
        """Some endpoints have another cause. They become a finding of their own."""
        with self._store.open() as history:
            finding = self._find(history, finding_id)
            if finding.state not in _DECIDED:
                raise FindingError(f"{finding_id} is {finding.state}, so it can't be split")
            wanted = set(map(shape, endpoints))
            moved = tuple(p for p in finding.proofs if shape(p.endpoint) in wanted)
            stay = tuple(p for p in finding.proofs if p not in moved)
            if wanted - {shape(p.endpoint) for p in moved}:
                raise FindingError("the finding doesn't have all of these endpoints")
            if not all(any(p.outcome == "proven" for p in part) for part in (moved, stay)):
                raise FindingError("both parts need an endpoint with a proof")
            new = finding.model_copy(update={
                "id": f"F-{uuid.uuid4().hex[:10]}", "proofs": moved,
                # New endpoints still go to the old one.
                "causes": tuple(f"{cause}, split off" for cause in finding.causes),
            })  # fmt: skip
            self._save(
                history, finding.model_copy(update={"proofs": stay}), by, f"split {new.id}", reason
            )
            return self._save(history, new, by, f"split from {finding.id}", reason)

    def link_code(self, finding_id: str, places: Iterable[CodePlace], by: str) -> Finding:
        """Say where a proven problem is in the code. Code inspection finds these places."""
        with self._store.open() as history:
            finding = self._find(history, finding_id)
            if finding.state not in ("proven", "confirmed"):
                raise FindingError(f"{finding_id} is {finding.state}, so no code can be linked")
            code = tuple(dict.fromkeys((*finding.code, *places)))
            return self._save(history, finding.model_copy(update={"code": code}), by, "link code",
                              ", ".join(f"{one.file}:{one.line}" for one in code))  # fmt: skip

    # When the agreed time is over

    def forget(self, runs: Collection[str], project: str = "") -> int:
        """Delete the evidence and decisions of these runs, and with `project` also its findings."""

        def change(entry: Entry) -> dict[str, Any] | None:
            kind, body = entry.record_id[:2], entry.body
            if kind in ("E-", "T-"):
                return None if body["run_id"] in runs else body
            return None if project and body["project"] == project else body

        with self._store.open() as history:
            return history.rewrite(change, self._clock(), "code", "the agreed time is over")

    # Tests that don't apply, and the draft

    def decide_test(
        self, ledger: Ledger, run_id: str, entry_id: str, *, accept: bool, by: str, reason: str
    ) -> Job:
        """Accept or reject "not applicable". The decision is sealed, and `waiting` looks there."""
        with self._store.open() as history:
            job = ledger.review(run_id, entry_id, accept=accept, by=by, reason=reason)
            action = "accept" if accept else "reject"
            self._append(history, _test(run_id, entry_id), job.reviewer, action, job.review, job)
            return job

    def waiting(self, project: str, ledger: Ledger, run_id: str) -> list[str]:
        """What a person or a replay still has to do. While there is anything, it's a draft."""
        with self._store.open() as history:
            found = self._all(history, project)
            sealed = {name: entry.action for name, entry in history.newest().items()}
        notes = [f"{one.id} ({one.entry_id}) needs a review" for one in found
                 if one.state == "proven"]  # fmt: skip
        notes += [
            f"{one.id} ({one.entry_id}) must still be repeated at {proof.endpoint}"
            + (f": {proof.reason}" if proof.reason else "")
            for one in found
            for proof in one.proofs
            if proof.outcome == "waiting"
        ]
        # Collecting twice changes nothing. If it would, somebody forgot to do it once.
        nowhere = Versions(product="", code="", library="")
        for claim in ledger.candidates(run_id):
            home = _home(found, claim)
            if not home or _add(home, claim, run_id, nowhere) != home:
                notes.append(f"{claim.entry_id} at {claim.endpoint} was claimed, but not collected")
        jobs = ledger.jobs(run_id)
        if not jobs:
            notes.append(f"there is no run with ID {run_id}")
        for job in jobs:
            decided = {"accept": True, "reject": False}.get(
                sealed.get(_test(run_id, job.entry_id), "")
            )
            if job.status is None:
                notes.append(f"{job.entry_id} isn't finished")
            elif job.status == "not_applicable" and (decided is None or decided != job.accepted):
                notes.append(f'{job.entry_id}: someone must decide if "not applicable" is right')
        return notes


def _test(run_id: str, entry_id: str) -> str:
    return f"T-{run_id}-{entry_id}"


def _reviewed(finding: Finding, by: str, reason: str) -> Finding:
    return finding.model_copy(update={
        "reviewer": by.strip(), "review": reason.strip(),
        "reviewed": tuple(dict.fromkeys(p.endpoint for p in finding.proofs
                                        if p.outcome == "proven")),
    })  # fmt: skip


def _seen(finding: Finding, proof: Proof) -> bool:
    return shape(proof.endpoint) in set(map(shape, finding.reviewed))


def _after_retest(finding: Finding, replay: Replay) -> dict[str, str]:
    """Without a clear answer, an open finding stays open here, and a fixed one stays fixed."""
    unsure = "gone" if finding.state == "fixed" else "proven"
    outcome = {"works": "proven", "gone": "gone"}.get(replay.outcome, unsure)
    return {"outcome": outcome, "reason": replay.reason}


def _proof(claim: CandidateFinding, run_id: str, versions: Versions) -> Proof:
    can_repeat = claim.recipe is not None and claim.proven
    return Proof(
        endpoint=claim.endpoint, accounts=claim.accounts, claim=claim.claim, run_id=run_id,
        versions=versions, recipe=claim.recipe, outcome="waiting" if can_repeat else "unproven",
        reason="" if can_repeat else _AI_PLACED if claim.recipe else _ONLY_AI,
    )  # fmt: skip


def _home(known: Iterable[Finding], claim: CandidateFinding) -> Finding | None:
    """The finding that this belongs to. A reviewer's split or merge counts more than the cause."""
    same = [one for one in known if one.entry_id == claim.entry_id]
    place, cause = shape(claim.endpoint), cause_of(claim.entry_id, claim.endpoint)
    here = (one for one in same if any(shape(p.endpoint) == place for p in one.proofs))
    return next(here, next((one for one in same if cause in one.causes), None))


def _add(finding: Finding, claim: CandidateFinding, run_id: str, versions: Versions) -> Finding:
    new = _proof(claim, run_id, versions)
    old = next((one for one in finding.proofs if one.key == new.key), None)
    if not old:
        if not new.recipe and any(
            p.recipe and shape(p.endpoint) == shape(new.endpoint) for p in finding.proofs
        ):
            return finding  # code already looks after this endpoint
        proofs = (*finding.proofs, new)
    elif old.run_id == run_id or old.outcome in ("waiting", "proven") or not new.recipe:
        return finding
    else:  # it had failed or was gone, and a new run claims it again
        proofs = tuple(new if one is old else one for one in finding.proofs)
    risk = finding.design_risk or claim.design_risk
    return finding.model_copy(update={"proofs": proofs, "design_risk": risk})
