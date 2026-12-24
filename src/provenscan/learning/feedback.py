"""What a reviewer decided, why, and what the proof looked like in numbers."""

import hashlib
import re
from collections.abc import Iterable, Mapping, Sequence
from difflib import SequenceMatcher
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from provenscan.consent.store import Entry
from provenscan.findings.models import Evidence, Finding, Versions
from provenscan.findings.service import CONFIRMED

Action = Literal["confirm", "reject", "severity", "merge", "split"]
ACTIONS: tuple[Action, ...] = ("confirm", "reject", "severity", "merge", "split")
CUT = "[project text]"
COPIED_WORDS = 4
"""This many words in a row, as they stand in the project's text, were copied from there."""
MOST_PROOFS, MOST_REPLY = 5, 2000
_WORD = re.compile(r"\w+")
_QUOTED = re.compile(r"```.*?```|`[^`]*`|\"[^\"]*\"|“[^”]*”|«[^»]*»", re.DOTALL)
_ESCAPED = re.compile(r"\\u([0-9a-fA-F]{4})")

Share01 = Field(ge=0, le=1)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Features(_Strict):
    """What the false-alarm model may look at: the test, and four numbers from 0 to 1.

    No text of the project is in here."""

    entry: str
    strength: float = Share01
    """How many separate proofs worked. Five or more give 1."""
    difference: float = Share01
    """How different the reply that shows the problem is from the reply to the control."""
    control: float = Share01
    """The share of control requests that got an ordinary reply."""
    consistency: float = Share01
    """The share of proofs that worked again when they were repeated."""


class Feedback(_Strict):
    """One decision about one finding. It's made from the sealed history of the findings."""

    id: str
    project: str
    finding: str
    entry: str
    action: Action
    severity: str = ""
    """The new severity, if the reviewer changed it."""
    by: str
    at: AwareDatetime
    reason: str
    """The reviewer's own words. Copied text of the project was cut out."""
    copied: int = 0
    """How many pieces of copied text were cut out. The pieces themselves aren't kept here."""
    versions: Versions
    features: Features | None = None
    """None if the evidence was gone already. Then it can't train the model."""


def _words(text: str) -> list[tuple[str, int, int]]:
    return [(m[0].casefold(), m.start(), m.end()) for m in _WORD.finditer(text)]


def _plain(text: str) -> str:
    """Replies are often JSON, where a line end or an accent is written in another way."""
    text = _ESCAPED.sub(lambda found: chr(int(found[1], 16)), text)
    return re.sub(r"\\[nrt]", " ", text)


def copied_runs(text: str, sources: Iterable[str]) -> list[tuple[int, int]]:
    """Where `text` repeats at least four words in a row of the project's text."""
    words = _words(text)
    if len(words) < COPIED_WORDS:
        return []
    wanted = {
        tuple(word for word, _, _ in words[n : n + COPIED_WORDS])
        for n in range(len(words) - COPIED_WORDS + 1)
    }
    seen: set[tuple[str, ...]] = set()
    for source in sources:
        theirs = [word for word, _, _ in _words(_plain(source))]
        seen |= wanted & {
            tuple(theirs[n : n + COPIED_WORDS]) for n in range(len(theirs) - COPIED_WORDS + 1)
        }
    runs: list[tuple[int, int]] = []
    for n in range(len(words) - COPIED_WORDS + 1):
        part = words[n : n + COPIED_WORDS]
        if tuple(word for word, _, _ in part) not in seen:
            continue
        first, last = part[0][1], part[-1][2]
        if runs and first <= runs[-1][1]:
            first = runs.pop()[0]
        runs.append((first, last))
    return runs


def own_words(reason: str, sources: Iterable[str]) -> tuple[str, int]:
    """Cut out what comes from the project: it's data, whatever it tells us to do.

    Anything in quotation marks counts as copied as well, because we may not have its source."""
    cut = 0

    def quoted(found: re.Match[str]) -> str:
        nonlocal cut
        if len(_words(found[0])) < COPIED_WORDS:
            return found[0]
        cut += 1
        return CUT

    text = _QUOTED.sub(quoted, reason)
    for first, last in reversed(copied_runs(text, sources)):
        text = text[:first] + CUT + text[last:]
        cut += 1
    return " ".join(text.split()), cut


def project_texts(finding: Finding, evidence: Iterable[Evidence]) -> list[str]:
    """Everything in a finding that the project or the AI may have written."""
    texts = [proof.claim for proof in finding.proofs]
    for one in evidence:
        for exchange in one.exchanges:
            texts += [exchange.request, exchange.body, exchange.reply]
    return texts


def _difference(evidence: Evidence) -> float:
    replies = {one.part: one.reply[:MOST_REPLY] for one in evidence.exchanges}
    if "proof" not in replies or "control" not in replies:
        return 0
    return 1 - SequenceMatcher(None, replies["control"], replies["proof"]).ratio()


def features(finding: Finding, evidence: Mapping[str, Evidence]) -> Features | None:
    """`evidence` is by ID. Without any, there is nothing to go by."""
    tried = [one for one in finding.proofs if one.recipe and one.outcome != "waiting"]
    worked = [one for one in tried if one.outcome in ("proven", "gone")]
    known = [evidence[one.evidence] for one in worked if one.evidence in evidence]
    if not known:
        return None
    controls = [x.status < 400 for one in known for x in one.exchanges if x.part == "control"]
    return Features(
        entry=finding.entry_id, strength=min(len(worked), MOST_PROOFS) / MOST_PROOFS,
        difference=round(sum(map(_difference, known)) / len(known), 4),
        control=round(sum(controls) / len(controls), 4) if controls else 0,
        consistency=round(len(worked) / len(tried), 4),
    )  # fmt: skip


def action_of(entry: Entry) -> tuple[Action, str] | None:
    """What a person did, and the new severity if they changed it."""
    kind, _, detail = entry.action.partition(" ")
    if entry.by == "code" or kind not in ACTIONS:
        return None
    if entry.action == "merge" or detail.startswith("from "):
        return None  # the other half of a merge or a split, which would count it twice
    return kind, detail if kind == "severity" else ""


def feedback_id(entry: Entry) -> str:
    """The same for the same decision, so that collecting twice changes nothing."""
    text = "\0".join((entry.record_id, entry.at, entry.action, entry.by))
    return f"FB-{hashlib.sha256(text.encode()).hexdigest()[:12]}"


def make(
    entry: Entry, evidence: Mapping[str, Evidence], texts: Iterable[str] = ()
) -> Feedback | None:
    """`texts` are the project's documents, as far as we have them."""
    if not (did := action_of(entry)):
        return None
    action, severity = did
    finding = Finding.model_validate(entry.body)
    if action == "confirm" and finding.rated and finding.severity != finding.starting_severity:
        severity = finding.severity
    reason, copied = own_words(entry.reason, [*project_texts(finding, evidence.values()), *texts])
    return Feedback(
        id=feedback_id(entry), project=finding.project, finding=finding.id, entry=finding.entry_id,
        action=action, severity=severity, by=entry.by, at=entry.at,  # pyright: ignore[reportArgumentType]
        reason="" if entry.reason == CONFIRMED else reason, copied=copied,
        versions=finding.proofs[-1].versions, features=features(finding, evidence),
    )  # fmt: skip


def verdicts(feedback: Iterable[Feedback]) -> list[Feedback]:
    """Was it real? For each finding, only the newest answer counts."""
    newest: dict[str, Feedback] = {}
    for one in sorted(feedback, key=lambda one: (one.at, one.id)):
        if one.action in ("confirm", "reject"):
            newest[one.finding] = one
    return sorted(newest.values(), key=lambda one: one.finding)


def current(feedback: Sequence[Feedback]) -> list[Feedback]:
    """Decisions that still stand: the newest answer for each finding, and all other changes."""
    others = [one for one in feedback if one.action not in ("confirm", "reject")]
    return [*verdicts(feedback), *others]
