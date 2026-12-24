"""Short pieces of advice, drafted from decisions that repeat and approved by a person."""

import re
from collections.abc import Collection, Iterable, Sequence
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from provenscan.learning.feedback import CUT, Action, Feedback, copied_runs, current

LEAST_FINDINGS = 3
"""The same decision about this many findings is a pattern."""
ALIKE = 0.3
LONGEST = 400
State = Literal["draft", "approved", "refused"]
FOR_THE_TESTER: tuple[Action, ...] = ("confirm", "reject")
"""Other decisions are about severity and grouping. Those are a reviewer's, never the AI's."""
_SMALL = frozenset(re.findall(r"\w+", """
    a an and are as at be because but by can does for from has have in is it its no not of on or
    so that the their there these they this to was were which will with"""))  # fmt: skip
_IDENTIFYING = {
    "an email address": r"[\w.+-]+@[\w-]+\.\w+",
    "a web address": r"https?://|\bwww\.|\b(?:[a-z0-9-]+\.){2,}[a-z]{2,}\b",
    "a path of the product": r"(?<!\w)/\w",
    "a finding's ID": r"\bF-[0-9a-f]{6,}",
    "a long number": r"\d{4,}",
}


class LearningError(Exception):
    """This can't be learned or released. The message says why."""


class Lesson(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    entry: str
    action: Action
    advice: str
    evidence: tuple[str, ...]
    """The findings behind it. A shared lesson loses them when its project is deleted."""
    project: str
    scope: Literal["project", "shared"] = "project"
    state: State = "draft"
    approved_by: str = ""
    approved_at: AwareDatetime | None = None
    offered: str = ""
    """The text for other projects, once a reviewer has confirmed that no details are left."""
    cleaned_by: str = ""
    agreed_by: str = ""
    """The owner who agreed to share exactly this text."""

    @property
    def for_the_tester(self) -> bool:
        return self.action in FOR_THE_TESTER

    def applies(self, project: str) -> bool:
        return self.scope == "shared" or self.project == project


class LessonDraft(BaseModel):
    model_config = ConfigDict(frozen=True)

    project: str
    entry: str
    action: Action
    advice: str
    evidence: tuple[str, ...] = Field(min_length=LEAST_FINDINGS)


def _meaning(text: str) -> set[str]:
    words = re.findall(r"[^\W\d_]{2,}", text.replace(CUT, " ").casefold())
    return {word for word in words if word not in _SMALL}


def _alike(one: set[str], two: set[str]) -> float:
    return len(one & two) / len(one | two) if one | two else 0


def _groups(feedback: Sequence[Feedback]) -> list[list[Feedback]]:
    """Reasons that share enough words, directly or through another one. Order doesn't matter.

    Without words of its own, a reason is like no other, so nothing is learned from it."""
    words = {one.id: _meaning(one.reason) for one in feedback}
    groups: list[list[Feedback]] = []
    for one in feedback:
        near = [g for g in groups
                if any(_alike(words[one.id], words[two.id]) >= ALIKE for two in g)]  # fmt: skip
        groups = [g for g in groups if g not in near]
        groups.append([one, *(two for g in near for two in g)])
    return groups


def _advice(group: Sequence[Feedback]) -> str:
    """A fixed sentence, with the reason that is most like all the others."""
    first, words = group[0], {one.id: _meaning(one.reason) for one in group}
    typical = min(
        group,
        key=lambda one: (
            -sum(_alike(words[one.id], other) for other in words.values()), one.reason,
        ),
    )  # fmt: skip
    start = {
        "reject": f"Before you report {first.entry}, check this. Reviewers rejected such reports",
        "confirm": f"Look closely for this in {first.entry}. Reviewers confirmed such problems",
        "severity": f"Reviewers rated {first.entry} as {first.severity} in such cases",
        "merge": f"Reviewers merged findings of {first.entry} in such cases",
        "split": f"Reviewers split findings of {first.entry} in such cases",
    }[first.action]
    room = LONGEST - len(start) - 2
    reason = typical.reason if len(typical.reason) <= room else typical.reason[: room - 3] + "..."
    return f"{start}: {reason}"


def propose_lessons(feedback: Iterable[Feedback]) -> list[LessonDraft]:
    """The same decision, for similar reasons, about at least three findings of one project."""
    piles: dict[tuple[str, str, Action, str], list[Feedback]] = {}
    for one in current(sorted(feedback, key=lambda one: one.id)):
        severity = one.severity if one.action == "severity" else ""
        piles.setdefault((one.project, one.entry, one.action, severity), []).append(one)
    return [
        LessonDraft(project=project, entry=entry, action=action, advice=_advice(group),
                    evidence=tuple(sorted({one.finding for one in group})))
        for (project, entry, action, _), pile in sorted(piles.items())
        for group in _groups(pile)
        if len({one.finding for one in group}) >= LEAST_FINDINGS
    ]  # fmt: skip


def check_advice(advice: str, sources: Iterable[str]) -> str:
    """The AI will read this, so it can't hold anything that the project wrote."""
    advice = " ".join(advice.split())
    if not advice or not advice.isprintable():
        raise LearningError("the advice needs ordinary text")
    if len(advice) > LONGEST:
        raise LearningError(f"the advice can have at most {LONGEST} characters")
    if CUT in advice:
        raise LearningError(
            "part of this advice was copied from the project, so write it in your own words"
        )
    if runs := copied_runs(advice, sources):
        first, last = runs[0]
        raise LearningError(f"this was copied from the project's text: {advice[first:last]!r}")
    return advice


def identifying(text: str, names: Collection[str]) -> list[str]:
    """What would clearly give the project away. A person looks for everything else."""
    found = [what for what, pattern in _IDENTIFYING.items() if re.search(pattern, text, re.I)]
    plain = " ".join(text.casefold().split())
    return found + [repr(name) for name in names if name and name.casefold() in plain]
