"""What a finding is, and the only ways in which its state can change."""

import re
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from provenscan.core.recipe import ProofRecipe

Severity = Literal["critical", "high", "medium", "low"]
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low")
State = Literal["candidate", "unproven", "proven", "confirmed", "rejected", "fixed", "merged"]
Outcome = Literal["waiting", "proven", "unproven", "gone"]
_PARAMETER = re.compile(r"\{[^/{}]*\}")


class FindingError(Exception):
    """This can't be done to the finding. The message says why."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Versions(_Strict):
    """What was tested, and with what."""

    product: str
    """The owner's name for the version of the product, such as a release number."""
    code: str
    library: str
    tester: str = ""


class Exchange(_Strict):
    """One request and its reply, without secrets or personal data. Long texts are cut."""

    id: str
    """The gateway keeps the longer version under this ID."""
    part: Literal["proof", "control"]
    request: str
    body: str = ""
    status: int
    reply: str


class Evidence(_Strict):
    """What a proof or a retest rests on. It's kept as a record of its own and never changes."""

    run_id: str
    at: AwareDatetime
    accounts: tuple[str, ...]
    versions: Versions
    outcome: str
    reason: str
    exchanges: tuple[Exchange, ...]
    left_out: int = 0
    """How many more requests there were. The gateway's log has them."""


class Proof(_Strict):
    """One way to show the problem, at one endpoint."""

    endpoint: str
    accounts: tuple[str, ...]
    claim: str
    run_id: str
    """The run that claimed it last."""
    versions: Versions
    recipe: ProofRecipe | None = None
    outcome: Outcome = "waiting"
    worked: int = 0
    """How many whole replays have worked. If the second is held back, the first still counts."""
    reason: str = ""
    evidence: str = ""
    """The ID of the newest evidence record."""

    @property
    def key(self) -> tuple[str, str]:
        """Two claims with the same key are the same proof."""
        return (self.recipe.finds, self.recipe.case) if self.recipe else ("AI", self.endpoint)


class CodePlace(_Strict):
    """Where a problem is in the code that Option 2 may read."""

    file: str = Field(min_length=1)
    line: int = Field(ge=1)
    commit: str = Field(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class Finding(_Strict):
    id: str
    project: str
    entry_id: str
    causes: tuple[str, ...]
    starting_severity: Severity
    severity: Severity
    design_risk: bool = False
    state: State = "candidate"
    proofs: tuple[Proof, ...]
    found_at: AwareDatetime
    reviewer: str = ""
    review: str = ""
    """The reviewer's reason, if one was needed."""
    reviewed: tuple[str, ...] = ()
    """The endpoints that the reviewer decided about."""
    rated: bool = False
    """Has a reviewer set the severity?"""
    into: str = ""
    """The finding that this one was merged into."""
    code: tuple[CodePlace, ...] = ()
    """The code inspection fills this in. It never changes the state or the score."""

    @model_validator(mode="after")
    def _is_possible(self) -> "Finding":
        """The last line of defence: an impossible record can't be written or read."""
        has = {proof.outcome for proof in self.proofs}
        if self.state in ("confirmed", "rejected", "fixed") and not self.reviewer.strip():
            raise ValueError(f"a {self.state} finding needs a named reviewer")
        if self.state in ("proven", "confirmed") and "proven" not in has:
            raise ValueError(f"a {self.state} finding needs a proof that code has repeated")
        if any(p.outcome in ("proven", "gone") and not (p.recipe and p.evidence and p.worked >= 2)
               for p in self.proofs):  # fmt: skip
            raise ValueError("a proof needs a recipe, evidence and two replays that worked")
        return self

    @property
    def endpoints(self) -> tuple[str, ...]:
        """Where the problem is. Once it's fixed, where it was."""
        still = [p.endpoint for p in self.proofs if p.outcome == "proven"]
        return tuple(dict.fromkeys(still or [p.endpoint for p in self.proofs]))


def shape(endpoint: str) -> str:
    """The same endpoint, whatever its parameters are called."""
    return _PARAMETER.sub("{}", endpoint)


def cause_of(entry_id: str, endpoint: str) -> str:
    """Our best guess at what is behind it, without the code. A reviewer can split or merge."""
    if entry_id.startswith("JWT"):
        return "how login tokens are checked"
    if entry_id == "RBAC-08":
        return "how sessions follow a change of role"
    return shape(endpoint).partition(" ")[2] or endpoint


def settle(finding: Finding) -> Finding:
    """The state that follows from the proofs. Only a reviewer or a retest does the rest."""
    outcomes = {proof.outcome for proof in finding.proofs}
    shown = {shape(p.endpoint) for p in finding.proofs if p.outcome == "proven"}
    state = finding.state
    if state in ("candidate", "unproven", "proven"):
        state = (
            "proven" if shown else "candidate" if "waiting" in outcomes else "unproven"
        )  # fmt: skip
    elif state != "merged" and shown - set(map(shape, finding.reviewed)):
        state = "proven"  # the reviewer hasn't seen this endpoint yet
    elif state == "fixed" and shown:
        state = "confirmed"  # it's back, and a reviewer had confirmed it before
    return finding.model_copy(update={"state": state})
