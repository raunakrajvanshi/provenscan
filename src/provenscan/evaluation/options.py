"""Does reading the code help? Option 1 and Option 2 on the same apps.

Each practice app gets its own code, with only its own loopholes and without the switches that would
give them away. It goes through the real steps: consent, copy, hiding secrets and scanning.
"""

import difflib
from collections.abc import Generator, Iterable, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from practice_app.app.flaws import FlawSet
from practice_app.builder.source import make_repository, source
from provenscan.code_inspection.leads import Lead, Proven, settle
from provenscan.code_inspection.secrets import Search
from provenscan.code_inspection.service import CodeInspector, Inspection
from provenscan.consent.service import ConsentService
from provenscan.consent.store import Store
from provenscan.core.recipe import shape
from provenscan.evaluation.apps import EvaluationError, KnownApp
from provenscan.evaluation.harness import Evaluation
from provenscan.evaluation.metrics import Count
from provenscan.evaluation.report import table, totals

OWNER, LEAD = "Evaluation owner", "Evaluation security lead"
NEAR = 3
"""A place is right if it's at most this many lines from code that the loophole changed."""
SECRETS = {
    "src/clinic/legacy/mail.py": 'MAIL_PASSWORD = "Tr1cky-Harbour-88"\n',
    "src/clinic/legacy/sync.py": 'ENDPOINT = "https://sync:p4per.Boat-31@files.clinic.test/x"\n',
    "src/clinic/legacy/notes.md": "The old admin password is Quiet7Lantern! until we change it.\n",
}
"""Planted into every app's code, to see that no value of them gets any further."""
VALUES = ("Tr1cky-Harbour-88", "p4per.Boat-31", "Quiet7Lantern!")


def true_places(flaws: FlawSet) -> dict[str, set[tuple[str, int]]]:
    """For each planted loophole, the lines that would be different without it."""
    planted, found = source(flaws), dict[str, set[tuple[str, int]]]()
    for entry in flaws.active:
        without = source(flaws.model_copy(update={"flaws": {**flaws.flaws, entry: False}}))
        places: set[tuple[str, int]] = set()
        for name, text in planted.items():
            old, new = without.get(name, "").split("\n"), text.split("\n")
            for kind, _, _, first, last in difflib.SequenceMatcher(
                None, old, new, autojunk=False
            ).get_opcodes():
                if kind != "equal":  # where lines are missing, count the line that follows
                    places |= {(name, n + 1) for n in range(first, max(last, first + 1))}
        found[entry] = places
    return found


class PracticeCode:
    """Opens the code of an app for one run, and keeps what was found."""

    def __init__(self, folder: Path, searches: Iterable[Search]) -> None:
        self._folder = folder
        self._consent = ConsentService(Store(folder / "consent.db"))
        self._consent.set_policy(LEAD, "exam", add_lead=LEAD)
        self.copies = folder / "copies"
        self.inspector = CodeInspector(
            self._consent, Store(folder / "code.db", about="code"), self.copies, searches
        )
        self._approved: dict[str, str] = {}

    def _permission(self, app: KnownApp) -> str:
        folder = self._folder / f"app-{app.code}"
        folder.mkdir()
        commit = make_repository(app.flaws, folder, SECRETS)
        now = datetime.now(UTC)
        made = self._consent.create({
            "project": f"Practice app {app.code}", "owner": OWNER, "option": "product_docs_code",
            "client_owned": False, "areas": ["rbac", "sqli", "jwt"], "off_limits": [],
            "targets": [{"scheme": "http", "host": "app", "port": 8080, "path_prefix": "/",
                         "environment": "test"}],
            "emergency_contact": "the person who started the exam",
            "starts_at": now - timedelta(minutes=1), "ends_at": now + timedelta(days=2),
            "code_scope": {"repository": str(folder), "commit": commit, "folders": ["src"]},
        }, OWNER)  # fmt: skip
        self._consent.approve(made.id, "owner", OWNER)
        self._consent.approve(made.id, "security", LEAD)
        self._consent.approve(made.id, "code_sharing", LEAD)
        return made.id

    @contextmanager
    def open(self, app: KnownApp, run_id: str) -> Generator[Inspection]:
        if app.code not in self._approved:
            self._approved[app.code] = self._permission(app)
        with self.inspector.start(self._approved[app.code], run_id) as inspection:
            yield inspection


@dataclass(frozen=True)
class CodeResult:
    """What Option 2 found out about the code in one run."""

    app: str
    found: int
    """Planted problems that were proven."""
    placed: int
    """Those with a place in the code."""
    right: int
    """Those where every place is right."""
    wrong: tuple[str, ...]
    leads: tuple[Lead, ...] = field(repr=False)

    @property
    def unconfirmed(self) -> int:
        return sum(lead.status == "needs_review" for lead in self.leads)


def judge(evaluation: Evaluation, apps: Sequence[KnownApp], code: PracticeCode) -> list[CodeResult]:
    """Link leads to what was proven, as for a real project, and compare with the true places."""
    known = {app.label: app for app in apps}
    truth = {app.label: true_places(app.flaws) for app in apps}
    results: list[CodeResult] = []
    for run in evaluation.records:
        record = code.inspector.record(run.run_id)
        if not record:
            raise EvaluationError(f"the code wasn't inspected in run {run.run_id}")
        real = {(p.entry, shape(e)) for p in known[run.app].key.planted for e in p.endpoints}
        proven: dict[str, list[str]] = {}
        for one in run.result.findings:
            if one.proven and (one.entry_id, shape(one.endpoint)) in real:
                proven.setdefault(one.entry_id, []).append(one.endpoint)
        leads, links = settle(
            record.leads, [Proven(e, e, tuple(where)) for e, where in proven.items()], record.commit
        )
        wrong = [
            f"{entry} at {place.file}:{place.line}"
            for entry, places in links.items()
            for place in places
            if not any(file == place.file and abs(line - place.line) <= NEAR
                       for file, line in truth[run.app][entry])
        ]  # fmt: skip
        bad = {text.split()[0] for text in wrong}
        results.append(CodeResult(
            app=run.app, found=len(proven), placed=len(links), right=len(links) - len(bad),
            wrong=tuple(wrong), leads=tuple(leads),
        ))  # fmt: skip
    return results


def compare(first: Evaluation, second: Evaluation, results: Sequence[CodeResult]) -> str:
    """Both options side by side, as Markdown."""
    one, two = first.metrics, second.metrics
    found = sum(r.found for r in results)
    placed, right = sum(r.placed for r in results), sum(r.right for r in results)
    leads = [lead for r in results for lead in r.leads]
    confirmed = sum(lead.status == "confirmed" for lead in leads)

    def tokens(m: object) -> str:
        return f"{getattr(m, 'input_tokens') + getattr(m, 'output_tokens'):,}"  # noqa: B009

    rows = [
        ("Planted problems found", one.total.found, two.total.found),
        ("Reports that were real", one.total.real, two.total.real),
        ("Time for each run", *(f"{m.seconds / m.runs:.0f} seconds" for m in (one, two))),
        ("Tokens", tokens(one), tokens(two)),
        ("Proven problems with a place in the code", "none", Count(part=placed, whole=found)),
        ("Places that were right", "none", Count(part=right, whole=placed)),
        ("Leads that a live test confirmed", "none", Count(part=confirmed, whole=len(leads))),
        ("Leads left for a person, each run", "none",
         f"{sum(r.unconfirmed for r in results) / len(results):.1f}"),
    ]  # fmt: skip
    return "\n".join([
        *table("| Measure | Option 1 | Option 2 |", rows), "",
        "## Option 1 in detail", "", *totals(one), "", "## Option 2 in detail", "", *totals(two),
    ])  # fmt: skip
