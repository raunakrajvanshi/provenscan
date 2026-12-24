"""What each test means, in words for people who don't build software."""

import hashlib
import json
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from provenscan.library.catalogue import ENTRY_IDS

PLAIN_ID = "PLAIN-TEXTS"
PLAIN_FILE = Path(__file__).parent / "plain.yaml"
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PlainText(_Strict):
    name: Text
    could_happen: Text
    who: Text
    """Who should fix it."""
    ask_for: Text


class PlainTexts(_Strict):
    """Approved as a whole, and any change cancels the approval."""

    id: str = Field(pattern=f"^{PLAIN_ID}$")
    version: int = Field(ge=1)
    texts: dict[str, PlainText]

    @model_validator(mode="after")
    def _one_for_each_test(self) -> "PlainTexts":
        if set(self.texts) != set(ENTRY_IDS):
            raise ValueError("every test needs a plain text, and nothing else does")
        return self

    @property
    def digest(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def as_text(self) -> str:
        return "\n\n".join([
            f"{self.id}, version {self.version}",
            *(f"{name}: {one.name}\n  {one.could_happen}\n  Who: {one.who}\n"
              f"  Ask for: {one.ask_for}" for name, one in self.texts.items()),
        ])  # fmt: skip


def read_plain(path: Path = PLAIN_FILE) -> PlainTexts:
    return PlainTexts.model_validate(yaml.safe_load(path.read_text()))
