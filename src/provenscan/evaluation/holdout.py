"""The final exam: apps that nobody has practised on.

Anyone who knows an app's seed can work out its answers, so the seeds are random and kept only in
an encrypted file. Results go into the same file, and only totals ever come out.
"""

import json
import os
import secrets
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from pydantic import AwareDatetime, BaseModel, ConfigDict

from provenscan.evaluation.apps import EvaluationError, KnownApp, Seeds, is_balanced, load

MOST_USES = 10
MIXED, REPAIRED = 4, 2


class Decision(BaseModel):
    """One release decision. Each one uses the set up a little."""

    model_config = ConfigDict(frozen=True)

    at: AwareDatetime
    by: str
    runner: str
    passed: bool
    reasons: tuple[str, ...]


class _Contents(BaseModel):
    id: str
    created: AwareDatetime
    by: str
    seeds: Seeds
    decisions: list[Decision] = []
    current: dict[str, Any] | None = None
    details: list[Any] = []


def _new_seeds() -> Seeds:
    while True:
        mixed = tuple(secrets.randbelow(2**60) + 2**59 for _ in range(MIXED))
        if is_balanced(mixed):
            repaired = tuple(secrets.randbelow(2**60) + 2**59 for _ in range(REPAIRED))
            return Seeds(mixed=mixed, repaired=repaired)


class Holdout:
    """Needs the key file. Without it, the sealed file says nothing."""

    def __init__(self, path: Path, key_path: Path) -> None:
        self._path, self._key_path = path, key_path

    def _cipher(self, *, create: bool = False) -> Fernet:
        if create and not self._key_path.exists():
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            handle = os.open(self._key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "wb") as file:
                file.write(Fernet.generate_key())
        try:
            return Fernet(self._key_path.read_bytes())
        except (OSError, ValueError) as error:
            raise EvaluationError("the holdout key is missing or damaged") from error

    def _read(self) -> _Contents:
        if not self.exists():
            raise EvaluationError("there is no holdout set yet, so create one first")
        try:
            return _Contents.model_validate_json(self._cipher().decrypt(self._path.read_bytes()))
        except InvalidToken as error:
            raise EvaluationError("the holdout file was altered, or the key is wrong") from error

    def _write(self, contents: _Contents, *, create: bool = False) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        draft = self._path.with_suffix(".new")
        draft.write_bytes(self._cipher(create=create).encrypt(contents.model_dump_json().encode()))
        draft.chmod(0o600)
        draft.replace(self._path)

    def exists(self) -> bool:
        return self._path.exists()

    def create(self, by: str, *, replace: bool = False) -> None:
        """Pick new secret apps. Results from the old set can't be compared with the new one."""
        if not by.strip():
            raise EvaluationError("your name is needed")
        if self.exists() and not replace:
            raise EvaluationError("there is a holdout set already")
        contents = _Contents(
            id=uuid.uuid4().hex[:12], created=datetime.now(UTC), by=by.strip(), seeds=_new_seeds()
        )
        self._write(contents, create=True)

    def apps(self) -> list[KnownApp]:
        """For the exam only."""
        return load("holdout", self._read().seeds)

    @property
    def id(self) -> str:
        """Random, so it says nothing about the seeds."""
        return self._read().id

    @property
    def decisions(self) -> list[Decision]:
        return self._read().decisions

    @property
    def current(self) -> dict[str, Any] | None:
        """The totals of the version now in use."""
        return self._read().current

    @property
    def needs_replacing(self) -> bool:
        return len(self._read().decisions) >= MOST_USES

    def record(self, decision: Decision, totals: dict[str, Any], details: object) -> None:
        """Count the use before anyone sees the result. A version that passes becomes current."""
        contents = self._read()
        contents.decisions.append(decision)
        contents.details.append(json.loads(json.dumps(details)))
        if decision.passed:
            contents.current = totals
        self._write(contents)
