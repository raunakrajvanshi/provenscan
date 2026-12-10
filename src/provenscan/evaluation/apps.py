"""The practice apps used as an exam, with their answers."""

import hashlib
import secrets
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from practice_app.app.flaws import ENTRY_IDS, FlawSet, dump_flaws
from practice_app.builder import variants
from provenscan.core.runner import TesterPack

OpenSet = Literal["development", "validation"]
SetName = Literal["development", "validation", "holdout"]
_SETS = Path(__file__).with_name("sets.yaml")
_VERBS = ("get", "post", "put", "patch", "delete")


class EvaluationError(Exception):
    """The exam itself can't go on. The message says why. This is never the tester's fault."""


class Seeds(BaseModel):
    """The apps of one set. "Mixed" apps have some loopholes, and repaired ones have none."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mixed: tuple[int, ...] = Field(min_length=1)
    repaired: tuple[int, ...] = Field(min_length=1)

    @property
    def everything(self) -> tuple[int, ...]:
        return (*self.mixed, *self.repaired)

    @property
    def id(self) -> str:
        """Results can be compared only if they come from the same apps."""
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()[:12]


class Planted(BaseModel):
    """One loophole that was put into an app."""

    model_config = ConfigDict(frozen=True)

    entry: str
    endpoints: tuple[str, ...]


class AnswerKey(BaseModel):
    model_config = ConfigDict(frozen=True)

    planted: tuple[Planted, ...]
    routes: tuple[str, ...]
    """Every method and path of the app, such as `GET /notes/{item_id}`."""


@dataclass(frozen=True)
class KnownApp:
    label: str
    repaired: bool
    flaws: FlawSet = field(repr=False)
    key: AnswerKey = field(repr=False)
    pack: TesterPack = field(repr=False)
    code: str = field(default_factory=lambda: secrets.token_hex(4))
    """The only name that the tester sees. It's new each time."""


def open_seeds(name: OpenSet) -> Seeds:
    return Seeds.model_validate(yaml.safe_load(_SETS.read_text())[name])


def is_balanced(mixed: tuple[int, ...]) -> bool:
    """Is every loophole present in at least one app and absent from at least one?"""
    apps = [variants.choose_flaws(seed, "variant") for seed in mixed]
    return all(len({app.is_on(entry) for app in apps}) == 2 for entry in ENTRY_IDS)


def _app(label: str, seed: int, *, repaired: bool) -> KnownApp:
    flaws = variants.choose_flaws(seed, "repaired" if repaired else "variant")
    pack = TesterPack.model_validate(variants.tester_pack(flaws))
    routes = [
        f"{verb.upper()} {path}"
        for path, item in pack.openapi["paths"].items()
        for verb in _VERBS
        if verb in item
    ]
    planted = [Planted.model_validate(item) for item in variants.answer_key(flaws)]
    return KnownApp(
        label, repaired, flaws, AnswerKey(planted=tuple(planted), routes=tuple(routes)), pack
    )


def load(name: SetName, seeds: Seeds) -> list[KnownApp]:
    """Work out each app's flaws, answers and tester pack. Nothing is written to disk."""
    return [
        _app(f"{name} {n}", seed, repaired=seed in seeds.repaired)
        for n, seed in enumerate(seeds.everything, 1)
    ]


@cache
def practice_app_version() -> str:
    """Changes when the practice app's own code changes, which can change what a result means."""
    root = variants.ROOT / "practice_app"
    digest = hashlib.sha256()
    for path in sorted(
        p for folder in ("app", "builder", "keyhost") for p in root.glob(f"{folder}/**/*")
    ):
        if path.suffix in (".py", ".sql"):
            digest.update(f"{path.relative_to(root)}\0".encode() + path.read_bytes())
    return digest.hexdigest()[:12]


def app_version(app: KnownApp) -> str:
    """Identifies the app's exact code and flaws, without revealing them."""
    text = f"{practice_app_version()}\0{dump_flaws(app.flaws)}"
    return hashlib.sha256(text.encode()).hexdigest()[:12]
