"""A lead says where the code looks wrong. It's never a finding: only a live test can prove one."""

import re
from collections import Counter
from collections.abc import Iterable
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from provenscan.code_inspection.routes import Pages
from provenscan.code_inspection.scanner import Spot
from provenscan.code_inspection.snapshot import Snapshot
from provenscan.core.recipe import shape
from provenscan.findings.models import CodePlace

Status = Literal["new", "confirmed", "needs_review"]
MANY = 5
"""Code that more pages than this use is shared. It says little about any one of them."""
# These loopholes look the same in the code. Only the product's replies tell them apart.
_ALIKE = ({"SQLI-01", "SQLI-02", "SQLI-03"}, {"RBAC-02", "RBAC-04"})
_ORDER = re.compile(r"""\border\s+by\s*(\{|%s|["']\s*[+%.])""", re.IGNORECASE)
_LIKE = re.compile(r"\bi?like\b", re.IGNORECASE)
_SIGN_IN = re.compile(r"passw|pwd|password_hash", re.IGNORECASE)


class Lead(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    entry_id: str
    also: tuple[str, ...] = ()
    """Other tests that the same code could fail."""
    file: str
    line: int = Field(ge=1)
    reason: str
    endpoints: tuple[str, ...] = ()
    """The pages that use this code, as far as that can be seen."""
    suggested_test: str
    source: Literal["rule", "ai"]
    status: Status = "new"

    @property
    def tests(self) -> frozenset[str]:
        return frozenset((self.entry_id, *self.also))

    def __str__(self) -> str:
        pages = ", ".join(self.endpoints[:MANY]) or "page unknown"
        more = f" and {len(self.endpoints) - MANY} more" if len(self.endpoints) > MANY else ""
        return f"{self.id} {self.entry_id} {self.file}:{self.line} ({pages}{more}): {self.reason}"


def suggest(entry_id: str, endpoints: tuple[str, ...]) -> str:
    if not endpoints:
        return f"Find the page that uses this code, and carry out {entry_id} on it."
    pages = ", ".join(endpoints[:MANY])
    more = f" and {len(endpoints) - MANY} more pages" if len(endpoints) > MANY else ""
    return f"Carry out {entry_id} on {pages}{more}."


def alike(entry_id: str) -> frozenset[str]:
    return frozenset(next((group for group in _ALIKE if entry_id in group), {entry_id}))


def _which_sql(spot: Spot, text: str) -> str:
    """Which of the SQL tests fits the command around this place."""
    part = "\n".join(text.split("\n")[max(spot.line - 3, 0) : spot.last_line])
    if _SIGN_IN.search(part):
        return "SQLI-05"
    if _ORDER.search(part):
        return "SQLI-06"
    return "SQLI-04" if _LIKE.search(part) else "SQLI-01"


def new_lead(
    number: int, entry_id: str, file: str, line: int, reason: str, endpoints: tuple[str, ...],
    source: Literal["rule", "ai"], also: Iterable[str] = (),
) -> Lead:  # fmt: skip
    return Lead(
        id=f"L-{number}", entry_id=entry_id, also=tuple(sorted({*also} - {entry_id})), file=file,
        line=line, reason=reason, endpoints=endpoints, source=source,
        suggested_test=suggest(entry_id, endpoints),
    )  # fmt: skip


def from_rules(snapshot: Snapshot, spots: Iterable[Spot], pages: Pages) -> list[Lead]:
    spots = sorted(spots, key=lambda one: (one.file, one.line, one.entry_id, one.rule))
    direct = {(one.file, one.line) for one in spots if one.rule == "sql-from-request"}
    leads: dict[tuple[str, str, int], Lead] = {}
    for spot in spots:
        entry = spot.entry_id
        if spot.rule == "sql-from-elsewhere" and (spot.file, spot.line) in direct:
            continue  # the same place, and the other rule knows more about it
        if spot.rule == "sql-from-request":
            entry = _which_sql(spot, snapshot.read(spot.file))
        if (key := (entry, spot.file, spot.line)) not in leads:
            leads[key] = new_lead(
                len(leads) + 1, entry, spot.file, spot.line, spot.reason,
                pages.at(spot.file, spot.line), "rule", (*spot.also, *alike(entry)),
            )  # fmt: skip
    return list(leads.values())


class Proven(NamedTuple):
    """A problem that was proven on the test copy."""

    id: str
    entry_id: str
    endpoints: tuple[str, ...]


def _fits(lead: Lead, finding: Proven) -> bool:
    if not lead.tests & alike(finding.entry_id):
        return False
    return bool({*map(shape, lead.endpoints)} & {*map(shape, finding.endpoints)})


def settle(
    leads: Iterable[Lead], findings: Iterable[Proven], commit: str
) -> tuple[list[Lead], dict[str, list[CodePlace]]]:
    """Compare leads with what was proven on the test copy.

    Returns every lead with its new status, and for each finding the places to link. If several
    leads fit, only those that the fewest pages share are linked, because they say the most."""
    leads = list(leads)
    confirmed: set[str] = set()
    links: dict[str, list[CodePlace]] = {}
    for finding in findings:
        fitting = [lead for lead in leads if _fits(lead, finding)]
        if not fitting:
            continue
        fewest = min(len(lead.endpoints) for lead in fitting)
        best = [lead for lead in fitting if len(lead.endpoints) == fewest]
        confirmed |= {lead.id for lead in best}
        links[finding.id] = [
            CodePlace(file=lead.file, line=lead.line, commit=commit) for lead in best
        ]
    done = [
        lead.model_copy(update={"status": "confirmed" if lead.id in confirmed else "needs_review"})
        for lead in leads
    ]
    return done, links


def count(leads: Iterable[Lead]) -> dict[str, int]:
    return dict(sorted(Counter(lead.status for lead in leads).items()))
