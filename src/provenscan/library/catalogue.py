"""The fixed list of tests. Each entry is used only after a person has approved that exact text."""

import hashlib
import json
from collections.abc import Collection, Iterable
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal, Protocol

import yaml
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from provenscan.checks.sqli.templates import SET_ID, TemplateSet, read_templates
from provenscan.gateway.tokens import WEAK_ID, WeakSecrets, read_weak_secrets

TEMPLATES = "sql_templates.yaml"
APPROVALS = "approvals.yaml"
ENTRY_IDS = (
    *(f"RBAC-{n:02}" for n in range(1, 9)),
    *(f"SQLI-{n:02}" for n in range(1, 8)),
    *(f"JWT-{n:02}" for n in range(1, 9)),
)
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=20)]


class LibraryError(Exception):
    """The library can't do this. The message says why."""


class MissingEntry(LibraryError):
    """There is no approved entry, so the test must not run from the model's memory instead."""


class CatalogueEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    title: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5)]
    area: Literal["rbac", "sqli", "jwt"]
    description: Text
    applies_when: Text
    safe_steps: tuple[Text, ...] = Field(min_length=1)
    proof: Text
    control: Text
    fix: Text
    severity: Literal["critical", "high", "medium", "low"]
    sources: tuple[str, ...] = Field(min_length=1)
    version: int = Field(ge=1)

    @model_validator(mode="after")
    def _area_matches(self) -> "CatalogueEntry":
        if self.id.partition("-")[0].lower() != self.area:
            raise ValueError("the area doesn't match the ID")
        return self

    @property
    def digest(self) -> str:
        """Changes when any word of the entry changes."""
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def as_text(self) -> str:
        steps = "\n".join(f"{n}. {step}" for n, step in enumerate(self.safe_steps, 1))
        return (
            f"{self.id}: {self.title}\n{self.description}\n\nApplies when: {self.applies_when}\n\n"
            f"Safe steps:\n{steps}\n\nProof: {self.proof}\nControl: {self.control}\n"
            f"Fix: {self.fix}\nSeverity: {self.severity}"
        )


class EntryApproval(BaseModel):
    """A named reviewer's approval of one exact version."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    version: int
    digest: str
    by: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
    at: AwareDatetime


class Gap(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    reason: str


def read_entries(folder: Path, sources: Collection[str]) -> tuple[list[CatalogueEntry], list[Gap]]:
    """Read every entry file. One that is incomplete becomes a gap and not an entry."""
    entries: list[CatalogueEntry] = []
    gaps: list[Gap] = []
    for path in sorted(folder.glob("*.yaml")):
        name = path.stem
        try:
            entry = CatalogueEntry.model_validate(yaml.safe_load(path.read_text()))
        except (ValidationError, yaml.YAMLError, UnicodeDecodeError) as error:
            fields = (
                {str(e["loc"][0]) if e["loc"] else str(e["msg"]) for e in error.errors()}
                if isinstance(error, ValidationError)
                else {"the file can't be read"}
            )
            gaps.append(Gap(id=name, reason=f"incomplete: {', '.join(sorted(fields))}"))
            continue
        unknown = [source for source in entry.sources if source not in sources]
        if entry.id != name or entry.id not in ENTRY_IDS:
            gaps.append(Gap(id=name, reason="the ID isn't in the test list or isn't the file name"))
        elif unknown:
            gaps.append(Gap(id=name, reason=f"unknown sources: {', '.join(unknown)}"))
        else:
            entries.append(entry)
    return entries, gaps


class Approvable(Protocol):
    """Anything that a person approves in one exact version."""

    @property
    def id(self) -> str: ...
    @property
    def version(self) -> int: ...
    @property
    def digest(self) -> str: ...


def why_not(one: Approvable | None, approvals: Collection[EntryApproval]) -> str:
    """Why this can't be used as it is now. Empty means that it's approved."""
    known = [approval for approval in approvals if one and approval.id == one.id]
    if one and any((a.version, a.digest) == (one.version, one.digest) for a in known):
        return ""
    return "changed since it was approved" if known else "not approved by a security reviewer"


class Catalogue:
    """Only complete, approved entries, and a gap for every test that doesn't have one."""

    def __init__(
        self,
        entries: Iterable[CatalogueEntry],
        approvals: Iterable[EntryApproval],
        gaps: Iterable[Gap] = (),
        templates: TemplateSet | None = None,
        weak_secrets: WeakSecrets | None = None,
    ) -> None:
        approvals = list(approvals)
        approved = {(a.id, a.version, a.digest) for a in approvals}
        seen_before = {approval[0] for approval in approved}
        self._entries: dict[str, CatalogueEntry] = {}
        reasons = {gap.id: gap.reason for gap in gaps}
        for entry in entries:
            if (entry.id, entry.version, entry.digest) in approved:
                self._entries[entry.id] = entry
            elif entry.id in seen_before:
                reasons[entry.id] = "changed since it was approved"
            else:
                reasons[entry.id] = "not approved by a security reviewer"
        missing = {i: "there is no entry" for i in ENTRY_IDS if i not in self._entries}
        self.list_gaps: dict[str, str] = {}
        """Lists that tests need, but that can't be used, and why."""
        for name, one in {SET_ID: templates, WEAK_ID: weak_secrets}.items():
            if reason := why_not(one, approvals):
                self.list_gaps[name] = reason
        self._templates, self._weak_secrets = templates, weak_secrets
        self.gaps = [Gap(id=i, reason=reason) for i, reason in sorted((missing | reasons).items())]

    def get(self, entry_id: str) -> CatalogueEntry:
        """Return exactly the approved version. Nothing similar is ever returned instead."""
        if entry_id not in self._entries:
            reason = next((gap.reason for gap in self.gaps if gap.id == entry_id), "no such test")
            raise MissingEntry(f"{entry_id} can't be used: {reason}")
        return self._entries[entry_id]

    def sql_templates(self) -> TemplateSet:
        """The database tests, only in the exact form that a person approved."""
        if not self._templates or SET_ID in self.list_gaps:
            raise MissingEntry(f"{SET_ID} can't be used: {self.list_gaps[SET_ID]}")
        return self._templates

    def weak_secrets(self) -> WeakSecrets:
        """The list that JWT-04 compares with. The gateway has its own copy of the same list."""
        if not self._weak_secrets or WEAK_ID in self.list_gaps:
            raise MissingEntry(f"{WEAK_ID} can't be used: {self.list_gaps[WEAK_ID]}")
        return self._weak_secrets

    @property
    def entries(self) -> list[CatalogueEntry]:
        return [self._entries[i] for i in ENTRY_IDS if i in self._entries]


def read_approvals(path: Path) -> list[EntryApproval]:
    data: object = yaml.safe_load(path.read_text()) if path.exists() else None
    return TypeAdapter(list[EntryApproval]).validate_python(data or [])


def approve(
    path: Path,
    entries: Iterable[Approvable],
    ids: Collection[str],
    by: str,
    at: datetime,
) -> list[EntryApproval]:
    """Record that a person has read these entries as they stand now."""
    if not by.strip():
        raise LibraryError("the reviewer's name is needed")
    chosen = [entry for entry in entries if entry.id in ids]
    if unknown := set(ids) - {entry.id for entry in chosen}:
        raise LibraryError(f"no complete entry for: {', '.join(sorted(unknown))}")
    new = [EntryApproval(id=e.id, version=e.version, digest=e.digest, by=by, at=at) for e in chosen]
    kept = [approval for approval in read_approvals(path) if approval.id not in ids]
    everything = sorted(kept + new, key=lambda approval: approval.id)
    text = yaml.safe_dump([a.model_dump(mode="json") for a in everything], sort_keys=False)
    path.write_text("# Written by: provenscan library approve. Don't edit by hand.\n" + text)
    return new


def source_ids(data: Path) -> set[str]:
    return {source["id"] for source in yaml.safe_load((data / "sources.yaml").read_text())}


def open_catalogue(data: Path) -> Catalogue:
    """Read the entries and their approvals from the library's folder."""
    entries, gaps = read_entries(data / "catalogue", source_ids(data))
    approvals = read_approvals(data / APPROVALS)
    templates = read_templates(data / TEMPLATES)
    return Catalogue(entries, approvals, gaps, templates, read_weak_secrets())
