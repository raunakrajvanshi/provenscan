"""One numbered set of lessons and the model, and the rules for letting it go live."""

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from provenscan.learning.false_alarms import FilterModel
from provenscan.learning.lessons import FOR_THE_TESTER, Lesson
from provenscan.versions import ROOT

PROTECTED = (
    "library_data/catalogue", "library_data/approvals.yaml", "library_data/sql_templates.yaml",
    "src/provenscan/gateway", "src/provenscan/consent", "src/provenscan/scoring",
    "src/provenscan/sealed.py",
)  # fmt: skip
"""Learning may never change these: tests, safety gateway, consent and score rules."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def protected_version(root: Path = ROOT) -> str:
    """Changes with any byte of a protected file."""
    digest = hashlib.sha256()
    for name in PROTECTED:
        place = root / name
        for path in sorted(place.rglob("*")) if place.is_dir() else [place]:
            if path.is_file() and "__pycache__" not in path.parts:
                digest.update(f"{path.relative_to(root)}\0".encode() + path.read_bytes() + b"\0")
    return digest.hexdigest()[:12]


class Bundle(_Strict):
    """There is no place in here for a test, a rule or a file. Unknown parts are refused."""

    version: int = Field(ge=1)
    lessons: tuple[Lesson, ...] = ()
    model: FilterModel | None = None
    model_note: str = ""
    """Why there is no model."""
    protected: str
    """The protected files that this bundle was made and tested with."""
    made_by: str
    made_at: AwareDatetime

    @model_validator(mode="after")
    def _is_approved(self) -> "Bundle":
        if any(one.state != "approved" or not one.approved_by for one in self.lessons):
            raise ValueError("every lesson needs an approval")
        return self

    @property
    def digest(self) -> str:
        """The same for the same lessons and model."""
        lessons = [[one.id, one.advice, one.scope, one.project] for one in self.lessons]
        model = self.model.model_dump(mode="json") if self.model else None
        text = json.dumps([sorted(lessons), model], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()[:12]

    @property
    def changes_the_tester(self) -> bool:
        """Only advice does. The model only orders and labels what is found already."""
        return any(one.for_the_tester for one in self.lessons)


class Share(_Strict):
    part: int = Field(ge=0)
    whole: int = Field(ge=0)

    @property
    def rate(self) -> Fraction | None:
        return Fraction(self.part, self.whole) if self.whole else None

    def __str__(self) -> str:
        rate = self.rate
        return "none" if rate is None else f"{self.part} of {self.whole} ({float(rate):.1%})"


class Rates(_Strict):
    found: Share
    """Planted problems that were found."""
    real: Share
    """Reports that were real."""


class Verdict(_Strict):
    """What the evaluation says about one bundle. Only totals, and nothing about single apps."""

    version: int
    digest: str
    protected: str
    compared_with: int
    """The bundle that was live then, or 0 for none."""
    apps: str
    """The set of unseen apps, which is the same for both."""
    tester: str
    without: Rates
    with_it: Rates
    exam_passed: bool = False
    """The release gate, on apps that nobody practises on."""
    reasons: tuple[str, ...] = ()
    at: AwareDatetime


def _lower(new: Share, old: Share) -> bool:
    return old.rate is not None and (new.rate is None or new.rate < old.rate)


def _higher(new: Share, old: Share) -> bool:
    return new.rate is not None and new.rate > (old.rate or 0)


def no_better(without: Rates, with_it: Rates) -> list[str]:
    """One rate must go up, and the other mustn't go down. Exact, without rounding."""
    reasons = [
        f"{name} went down from {old} to {new}"
        for name, old, new in (
            ("the found rate", without.found, with_it.found),
            ("the real rate", without.real, with_it.real),
        )
        if _lower(new, old)
    ]
    if not (_higher(with_it.found, without.found) or _higher(with_it.real, without.real)):
        reasons.append("neither the found rate nor the real rate went up")
    return reasons


def why_not(bundle: Bundle, verdict: Verdict, live: int, protected: str) -> list[str]:
    """Everything that speaks against a release. The counts are checked again here."""
    reasons = [*verdict.reasons, *no_better(verdict.without, verdict.with_it)]
    if not verdict.exam_passed and not reasons:  # otherwise the reason is there already
        reasons.append("it hasn't passed the final exam")
    if (verdict.version, verdict.digest) != (bundle.version, bundle.digest):
        reasons.append("the test was about another bundle")
    if verdict.compared_with != live:
        reasons.append("another bundle has gone live since the test")
    if not protected == bundle.protected == verdict.protected:
        reasons.append("tests, gateway, consent or score rules have changed since it was made")
    return list(dict.fromkeys(reasons))


@dataclass(frozen=True)
class Active:
    """The lessons that a tester gets for a whole run. `core` knows only its shape."""

    bundle: Bundle | None = None
    note: str = ""
    everywhere: bool = False
    """Only for the evaluation, which has no real projects: use private lessons there as well."""

    @property
    def name(self) -> str:
        """Saved with every result."""
        name = f"v{self.bundle.version} {self.bundle.digest}" if self.bundle else "none"
        return f"{name} ({self.note})" if self.note else name

    def about(self, entry_id: str, project: str) -> tuple[str, ...]:
        return tuple(
            one.advice
            for one in (self.bundle.lessons if self.bundle else ())
            if one.entry == entry_id and one.action in FOR_THE_TESTER
            and (self.everywhere or one.applies(project))
        )  # fmt: skip


def notes_for_reviewers(lessons: Iterable[Lesson], project: str) -> Mapping[str, list[str]]:
    """Lessons about severity and grouping, by test. They're shown beside the queue."""
    found: dict[str, list[str]] = {}
    for one in lessons:
        if not one.for_the_tester and one.applies(project):
            found.setdefault(one.entry, []).append(one.advice)
    return found
