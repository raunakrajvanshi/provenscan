"""The published rules of the score: one versioned file that a person approves."""

import hashlib
import json
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from provenscan.findings.models import SEVERITIES, Severity

RULES_ID = "SCORE-RULES"
RULES_FILE = Path(__file__).parent / "rules.yaml"
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Points = Annotated[int, Field(ge=1, le=100)]
Name = Literal["rbac", "sqli", "jwt"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Area(_Strict):
    name: Text
    points: Points


class Label(_Strict):
    least: int = Field(ge=0, le=100)
    text: Text


class Rules(_Strict):
    id: str = Field(pattern=f"^{RULES_ID}$")
    version: int = Field(ge=1)
    areas: dict[Name, Area]
    deductions: dict[Severity, Points]
    limits: dict[Severity, int]
    labels: tuple[Label, ...] = Field(min_length=1)
    least_coverage: Points

    @model_validator(mode="after")
    def _makes_sense(self) -> "Rules":
        """A worse problem must never cost less, or fixing something could lower a score."""
        if len(self.areas) != 3 or sum(area.points for area in self.areas.values()) != 100:
            raise ValueError("the three areas must add up to 100 points")
        if set(self.deductions) != set(SEVERITIES):
            raise ValueError("every severity needs a deduction")
        cost = [self.deductions[level] for level in SEVERITIES]
        if cost != sorted(cost, reverse=True):
            raise ValueError("a worse problem can't cost less")
        limits = [self.limits.get(level, 100) for level in SEVERITIES]
        if limits != sorted(limits) or not all(0 <= limit <= 100 for limit in limits):
            raise ValueError("a worse problem can't have a higher limit")
        starts = [label.least for label in self.labels]
        if starts[0] != 0 or starts != sorted(set(starts)):
            raise ValueError("the labels must start at 0 and go up")
        return self

    @property
    def digest(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def label(self, total: int) -> str:
        return next(label.text for label in reversed(self.labels) if label.least <= total)

    def as_text(self) -> str:
        areas = [f"  {area.name}: {area.points}" for area in self.areas.values()]
        cost = [f"  {level}: {self.deductions[level]}" for level in SEVERITIES]
        limits = [
            f"  {level}: {self.limits[level]}" for level in SEVERITIES if level in self.limits
        ]
        labels = [f"  from {label.least}: {label.text}" for label in self.labels]
        return "\n".join([
            f"{self.id}, version {self.version}", "Points of each area:", *areas,
            "One open problem takes from its area:", *cost,
            "The most that the total can be while such a problem is open:", *limits,
            "Labels:", *labels,
            f"No score if fewer than {self.least_coverage}% of the tests were completed",
        ])  # fmt: skip


def read_rules(path: Path = RULES_FILE) -> Rules:
    return Rules.model_validate(yaml.safe_load(path.read_text()))
