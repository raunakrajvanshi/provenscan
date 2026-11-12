"""The flaw file: which loopholes are switched on. Only this module reads it."""

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, model_validator

ENTRY_IDS: tuple[str, ...] = (
    *(f"RBAC-{n:02}" for n in range(1, 9)),
    *(f"SQLI-{n:02}" for n in range(1, 8)),
    *(f"JWT-{n:02}" for n in range(1, 9)),
)
Profile = Literal["vulnerable", "repaired", "variant"]


class FlawSet(BaseModel):
    """A validated flaw file. Entries that are left out are off."""

    seed: int = 0
    profile: Profile = "repaired"
    flaws: dict[str, bool] = {}

    @model_validator(mode="after")
    def _known_entries(self) -> "FlawSet":
        unknown = sorted(set(self.flaws) - set(ENTRY_IDS))
        if unknown:
            raise ValueError(f"unknown catalogue entries: {', '.join(unknown)}")
        return self

    def is_on(self, entry_id: str) -> bool:
        if entry_id not in ENTRY_IDS:
            raise KeyError(entry_id)
        return self.flaws.get(entry_id, False)

    @property
    def active(self) -> list[str]:
        return [e for e in ENTRY_IDS if self.is_on(e)]


def load_flaws(path: Path) -> FlawSet:
    return FlawSet.model_validate(yaml.safe_load(path.read_text()))


def dump_flaws(flaws: FlawSet) -> str:
    return yaml.safe_dump(flaws.model_dump(), sort_keys=False)
