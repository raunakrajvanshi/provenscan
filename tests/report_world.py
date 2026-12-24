"""Reports for a stand-in clinic: a real permission, gateway run, proof and score."""

import asyncio
from collections.abc import Collection
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from provenscan.code_inspection.secrets import our_search
from provenscan.code_inspection.service import CodeInspector
from provenscan.consent.store import Store
from provenscan.core.planner import Ledger
from provenscan.findings.models import Finding
from provenscan.learning.service import Learning
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.reports.cleanup import Agreed, Cleanup
from provenscan.reports.data import ReportData, Reports, project_id, read_sources
from provenscan.reports.people import People
from provenscan.reports.plain import read_plain
from provenscan.reports.site import Doors, make_site
from provenscan.scoring.rules import read_rules
from provenscan.scoring.service import SavedScore, ScoreService
from tests import library_world
from tests.clinic_world import ClinicWorld
from tests.code_world import nothing
from tests.consent_samples import LEAD, OWNER, request
from tests.findings_world import REVIEWER, Desk, versions

PROJECT, OTHER = "Clinic booking app", "Another app"
DEVELOPER, LEADER, STRANGER = "Dev Developer", "Lena Leader", "Otto Other"
PASSWORD = "correct horse battery"
TEXTS = read_plain()


class ReportWorld:
    def __init__(self, folder: Path, *flaws: str, not_approved: str = "") -> None:
        self.desk = Desk(ClinicWorld(folder, *(flaws or ("RBAC-01",))))
        self.live, self.folder = self.desk.world.live, folder
        self.consent, self.findings = self.live.consent, self.desk.service
        self.rules = read_rules()
        self.agreed = Agreed(self.consent, self.live.records, lambda: self.live.now)
        self.people = People(
            Store(folder / "reports.db", about="reports"), self.consent, lambda: self.live.now
        )
        self.doors = Doors(lambda: self.live.now.timestamp())
        self.tests_version, self.not_approved = "t1", not_approved
        self.scores = self.office()

    def ledger(self) -> Ledger:
        """The world's own checks use another file, because this run has every test."""
        return Ledger(self.folder / "runs.db")

    def office(self) -> ScoreService:
        return ScoreService(
            Store(self.folder / "scores.db", about="scores"), self.findings, self.ledger(),
            self.rules, "", self.tests_version, clock=lambda: self.live.now,
        )  # fmt: skip

    @property
    def reports(self) -> Reports:
        return Reports(
            self.people, self.consent, self.agreed, self.office(), self.findings, self.ledger,
            library_world.catalogue(*ENTRY_IDS), TEXTS, self.not_approved,
            read_sources(library_world.DATA), self.code.record,
        )  # fmt: skip

    @property
    def code(self) -> CodeInspector:
        """Nearly all of these projects are checked without their code."""
        return CodeInspector(
            self.consent, Store(self.folder / "code.db", about="code"), self.folder / "copies",
            (our_search,), look=nothing, clock=lambda: self.live.now, every=0.02,
        )  # fmt: skip

    @property
    def learning(self) -> Learning:
        return Learning(Store(self.folder / "learning.db", about="learning"), self.findings,
                        self.consent, clock=lambda: self.live.now)  # fmt: skip

    @property
    def cleanup(self) -> Cleanup:
        return Cleanup(
            self.agreed, self.live.records, self.findings, self.office(), self.ledger,
            self.folder / "traces", self.code, self.learning, lambda: self.live.now,
        )  # fmt: skip

    def check(self, *, without: Collection[str] = (), confirm: bool = True) -> list[Finding]:
        """One whole check: find, repeat, review and score. The other tests are just completed."""
        job = self.desk.job()
        self.desk.world.go("RBAC-01")
        self.findings.collect(self.desk.world.ledger(), job.run_id, PROJECT, versions())
        job = self.desk.world.job(app=PROJECT, allowed=self.desk.allowed)
        found = asyncio.run(self.findings.prove(job, self.desk.replayer, versions()))
        if confirm:
            for one in found:
                if one.state == "proven":
                    self.findings.confirm(one.id, REVIEWER)
        self.run(job.run_id, without)
        (self.folder / "traces").mkdir(exist_ok=True)
        (self.folder / f"traces/{job.run_id}.jsonl").write_text("{}")
        self.score()
        return self.findings.findings(PROJECT)

    def run(self, name: str, without: Collection[str] = ()) -> None:
        ledger = self.ledger()
        ledger.start(name, ENTRY_IDS, "x")
        for entry in ENTRY_IDS:
            status = "blocked" if entry in without else "completed"
            ledger.finish(name, entry, status, "held <b>back</b>" if entry in without else "tried")

    def score(self) -> SavedScore:
        self.live.wait(1)
        return self.office().make(PROJECT, self.live.run, "product_docs")

    def report(self) -> ReportData:
        return self.reports.report(PROJECT)

    def permission(self, project: str = OTHER, *, approve: bool = True, **more: object) -> str:
        """Another permission, from now on for a week."""
        now = self.live.now
        details = request(project=project, starts_at=now, ends_at=now + timedelta(days=7), **more)
        made = self.consent.create(details, OWNER)
        if approve:
            self.consent.approve(made.id, "owner", str(details["owner"]))
            self.consent.approve(made.id, "security", LEAD)
        return made.id

    # The site

    def accounts(self) -> None:
        for name in (OWNER, LEAD, DEVELOPER, STRANGER):
            self.people.set_account(name, PASSWORD, LEAD)
        self.people.set_account(LEADER, PASSWORD, LEAD, leader=True)
        self.people.set_developer(PROJECT, DEVELOPER, OWNER)

    def browser(self, name: str = "", password: str = PASSWORD) -> TestClient:
        client = TestClient(
            make_site(self.reports, self.people, doors=self.doors), "http://127.0.0.1",
            follow_redirects=False,
        )  # fmt: skip
        if name:
            answer = client.post("/sign-in", data={"name": name, "password": password})
            assert answer.status_code == 303, answer.text
        return client


def at(page: str, project: str = PROJECT) -> str:
    return f"/projects/{project_id(project)}/{page}"
