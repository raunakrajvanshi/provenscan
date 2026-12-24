"""An invented project for the saved pages and for the reading test.

Usage: uv run python -m tests.report_samples     writes examples/report/ again
"""

from datetime import UTC, datetime
from pathlib import Path

from provenscan.code_inspection.leads import new_lead
from provenscan.code_inspection.secrets import Secret
from provenscan.code_inspection.service import CodeRecord
from provenscan.findings.models import CodePlace, Evidence, Exchange, Versions
from provenscan.library.catalogue import ENTRY_IDS
from provenscan.reports import pages
from provenscan.reports.data import (
    OtherFinding,
    ProjectSummary,
    ReportData,
    ReportFinding,
    ReportProof,
    ReportTest,
    main_reason,
    project_id,
    read_sources,
)
from provenscan.reports.plain import read_plain
from provenscan.scoring.service import SavedScore
from tests import library_world
from tests.scoring_world import RULES, covered, found, result

FOLDER = Path(__file__).parent.parent / "examples/report"
AT = datetime(2027, 1, 7, 14, 30, tzinfo=UTC)
PROJECT = "Riverside Clinic bookings (invented)"
TEXTS, LIBRARY = read_plain(), library_world.catalogue(*ENTRY_IDS)
SOURCES = read_sources(library_world.DATA)
PLACES = {
    "F-1": ("RBAC-02", ("GET /admin/export", "POST /admin/users")),
    "F-2": ("JWT-06", ("GET /me",)),
}


def _evidence(place: str) -> Evidence:
    def one(number: int, part: str, account: str, status: int, reply: str) -> Exchange:
        return Exchange.model_validate({
            "id": f"G-{number}", "part": part, "request": f"{place} as {account}",
            "status": status, "reply": reply,
        })  # fmt: skip

    return Evidence(
        run_id="R-1", at=AT, accounts=("nurse", "admin"), outcome="works", reason="it was allowed",
        versions=Versions(product="2.4", code="0123456789abcdef", library="fedcba987654"),
        exchanges=(one(1, "control", "admin", 200, '{"rows": 12}'),
                   one(2, "control", "nobody", 401, '{"detail": "sign in"}'),
                   one(3, "proof", "nurse", 200, '{"rows": 12, "note": "<b>not</b> bold"}')),
        left_out=2,
    )  # fmt: skip


def _code() -> CodeRecord:
    """What reading the code added: a place for F-1, a lead without a proof, and one secret."""
    first = new_lead(1, "RBAC-02", "src/admin/export.py", 42, "The check is only made sometimes.",
                     ("GET /admin/export",), "rule")  # fmt: skip
    second = new_lead(2, "SQLI-01", "src/search.py", 17, "A value from the request becomes part of "
                      "the text of a database command.", ("GET /search",), "rule")  # fmt: skip
    return CodeRecord(
        run_id="R-1", project=PROJECT, consent_id="C-1", commit="0" * 40, folders=("src",),
        files=48, left_out={"holds settings of an environment": 1},
        secrets=(Secret(kind="value of a secret", file="src/mail.py", line=9),),
        not_inspected=("TypeScript: 3 files",), deleted_at=AT,
        leads=(first.model_copy(update={"status": "confirmed"}),
               second.model_copy(update={"status": "needs_review"})),
    )  # fmt: skip


def sample() -> ReportData:
    """One high and one medium problem, one test that was blocked, and Option 2."""
    counted = [
        found("high", name="F-1", endpoints=2).model_copy(update={"entry_id": "RBAC-02"}),
        found("medium", "JWT", name="F-2").model_copy(update={"entry_id": "JWT-06"}),
    ]
    seen = found("high", "SQLI", name="L-2", state="unproven", code_only=True)
    made = result(*counted, seen, coverage=covered(SQLI_03="missing", JWT_08="not_applicable",
                                             option="product_docs_code"))  # fmt: skip
    score = SavedScore(project=PROJECT, run_id="R-1", at=AT, rules_digest=RULES.digest,
                       tests_version="a1b2c3", result=made)  # fmt: skip
    findings: list[ReportFinding] = []
    for one in made.deductions:
        entry, places = PLACES[one.finding_id]
        test = LIBRARY.get(entry)
        findings.append(ReportFinding(
            id=one.finding_id, entry_id=entry, severity=one.severity, points=one.points,
            state="confirmed", plain=TEXTS.texts[entry], test=test, endpoints=places,
            sources=tuple(SOURCES[name] for name in test.sources), reviewer="Sam Security",
            proofs=tuple(ReportProof(endpoint=place, outcome="proven", accounts=("nurse", "admin"),
                                     claim="the request was allowed", reason="it was allowed",
                                     evidence=_evidence(place)) for place in places),
            code=(CodePlace(file="src/admin/export.py", line=42, commit="0" * 40),)
            if entry == "RBAC-02" else (),
        ))  # fmt: skip
    special = {
        "SQLI-03": ("blocked", "nobody approved the delay tests in time", False),
        "JWT-08": ("not applicable, accepted by Sam Security", "there is only one product", True),
    }
    tests = tuple(
        ReportTest(entry_id=one, name=TEXTS.texts[one].name, ending=ending, reason=reason,
                   known=known)
        for one in ENTRY_IDS
        for ending, reason, known in [special.get(one, ("completed", "", True))]
    )  # fmt: skip
    return ReportData(
        project=PROJECT, project_id=project_id(PROJECT), score=score,
        main_reason=main_reason(made, TEXTS), findings=tuple(findings), tests=tests, code=_code(),
        others=(OtherFinding(id="F-3", entry_id="RBAC-07", state="rejected",
                             reason="these fields are public"),),
    )  # fmt: skip


def overview() -> list[ProjectSummary]:
    def one(project: str, **more: object) -> ProjectSummary:
        fields = {"project": project, "project_id": project_id(project), "status": "final",
                  "completed": 23, "counted": 23, "option": "product_docs", "consent": "active",
                  "checked_at": AT, "rules_version": 1, "tests_version": "a1b2c3"}  # fmt: skip
        return ProjectSummary.model_validate(fields | more)

    empty = {"total": None, "status": "not checked", "completed": 0, "counted": 0,
             "checked_at": None, "rules_version": None, "tests_version": ""}  # fmt: skip
    return [
        one("Archive search (invented)", total=94, label="Strong", change=25),
        one("Lab results (invented)", total=39, label="Stop and fix", status="draft",
            compare="other tests", tests_version="d4e5f6"),
        one("Parking permits (invented)", status="paused"),
        one(PROJECT, total=69, label="Fix soon", compare="first", completed=21, counted=22,
            option="product_docs_code", consent="expired"),
        one("Staff directory (invented)", status="incomplete", compare="no number", completed=14),
        one("Volunteer rota (invented)", consent="draft", **empty),
    ]  # fmt: skip


def saved_pages() -> dict[str, str]:
    data = sample()
    projects = pages.projects(overview(), {data.project_id}, "Lena Leader")
    return {
        "report.html": pages.report(data, download=True),
        "technical.html": pages.technical(data, download=True),
        "projects.html": projects.replace(
            '<link rel="stylesheet" href="/style.css">', f"<style>{pages.STYLE}</style>"
        ),
    }


if __name__ == "__main__":
    FOLDER.mkdir(parents=True, exist_ok=True)
    for name, text in saved_pages().items():
        (FOLDER / name).write_text(text)
