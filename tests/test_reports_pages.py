"""The pages: right numbers, no leaks, readable for everyone, and safe with hostile text."""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from provenscan.code_inspection.secrets import Secret
from provenscan.findings.models import CodePlace
from provenscan.reports import pages
from provenscan.reports.data import ProjectSummary, ReportData, project_id
from provenscan.scoring.score import How, ScoreError
from provenscan.scoring.service import SavedScore
from tests.consent_samples import LEAD, OWNER
from tests.report_samples import AT, FOLDER, PROJECT, overview, sample, saved_pages
from tests.report_world import LEADER, ReportWorld
from tests.report_world import PROJECT as CLINIC
from tests.scoring_world import RULES, covered, found, result

NOTE = "100 means that no problems were found in the tested areas. It doesn't mean that the product"
VOID = {"meta", "link", "input", "br"}
EVIL = "<script>alert(1)</script>\x1b[2J\u202e\"'>{{ 7 * 7 }}"


@dataclass
class Page(HTMLParser):
    """Collects what the checks below need."""

    html: str
    tags: list[tuple[str, dict[str, str | None]]] = field(
        default_factory=list[tuple[str, dict[str, str | None]]]
    )
    words: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    inside: list[str] = field(default_factory=list[str])

    def __post_init__(self) -> None:
        super().__init__()
        self.feed(self.html)
        self.close()
        assert self.inside == [], "a tag isn't closed"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        if tag not in VOID:
            self.inside.append(tag)

    def handle_endtag(self, tag: str) -> None:
        assert self.inside.pop() == tag, f"{tag} is closed in the wrong place"

    def handle_data(self, data: str) -> None:
        if data.strip():
            self.words.append((self.inside[-1] if self.inside else "", data.strip()))

    def all(self, tag: str) -> list[dict[str, str | None]]:
        return [attrs for name, attrs in self.tags if name == tag]

    @property
    def text(self) -> str:
        return " ".join(word for tag, word in self.words if tag != "style")


def every_page() -> dict[str, str]:
    data = sample()
    deleted = data.model_copy(update={
        "score": data.score and data.score.summary(), "findings": (), "tests": (), "others": (),
    })  # fmt: skip
    nothing = ReportData(project=PROJECT, project_id=data.project_id, score=None, main_reason="x")
    return {
        "projects": pages.projects(overview(), {data.project_id}, LEADER),
        "no projects": pages.projects([], set(), OWNER),
        "sign-in": pages.sign_in("Wrong."),
        "message": pages.message("Not found", "No such page.", OWNER),
        **{f"{name}, {state}": make(one, OWNER, download=state == "download")
           for name, make in (("report", pages.report), ("technical", pages.technical))
           for state, one in {"full": data, "download": data, "deleted": deleted,
                              "nothing": nothing}.items()},
    }  # fmt: skip


PAGES = every_page()


# What it says


@pytest.mark.parametrize("name", ["report.html", "technical.html", "projects.html"])
def test_the_saved_pages_are_current(name: str) -> None:
    """If a change was meant: uv run python -m tests.report_samples"""
    assert (FOLDER / name).read_text() == saved_pages()[name]


def test_the_owner_sees_the_important_things_first() -> None:
    page = Page(PAGES["report, full"])
    text = page.text
    order = ["69", "out of 100", "Fix soon", "A high problem is open", "21 of 22 (95.4%)",
             "Option 2", "What to fix first", "Ordinary users can use features",
             "What this score means", NOTE]  # fmt: skip
    places = [text.index(one) for one in order]
    assert places == sorted(places)
    for heading in ("What could happen", "How serious it is", "Who should fix it"):
        assert text.count(heading) == 2


def test_the_limit_of_the_score_is_always_explained(tmp_path: Path) -> None:
    assert all(NOTE in PAGES[name] for name in ("report, full", "report, download",
                                                "report, deleted"))  # fmt: skip
    perfect = saved(result())
    page = pages.report(ReportData(project="x", project_id="P-1", score=perfect, main_reason="x"))
    assert NOTE in page and "No open problems were found." in page


def test_the_developer_sees_everything_needed_to_repeat_it() -> None:
    text = Page(PAGES["technical, full"]).text
    for wanted in (
        "GET /admin/export", "POST /admin/users", "Control:", "How to repeat it", "How to fix it",
        "Sources", "src/admin/export.py:42", "000000000000", "nurse, admin", "2 more requests",
        "No place in the code was linked", "Seen only in the code",
    ):  # fmt: skip
        assert wanted in text, wanted
    assert "Blocked nobody approved the delay tests in time" in text
    assert "Not applicable, accepted by Sam Security there is only one product" in text
    assert "F-3: RBAC-07, rejected: these fields are public" in text


def test_what_reading_the_code_added() -> None:
    text = Page(PAGES["technical, full"]).text
    for wanted in (
        "L-2: SQLI-01, high, at src/search.py:17", "Carry out SQLI-01 on GET /search.",
        "take no points", "48 files of commit 000000000000", "Our copy was deleted on",
        "holds settings of an environment: 1", "TypeScript: 3 files", "src/mail.py:9",
        "value of a secret", "No scanner finds every secret",
    ):  # fmt: skip
        assert wanted in text, wanted
    assert "L-1" not in text, "it's shown with the finding that it belongs to"
    assert "We found 1 password or key written in the code. It takes no points." in (
        Page(PAGES["report, full"]).text
    )


def test_a_copy_that_is_still_there_is_admitted() -> None:
    data = sample()
    assert data.code
    code = data.code.model_copy(update={"deleted_at": None, "secrets": (), "left_out": {}})
    page = Page(pages.technical(data.model_copy(update={"code": code}))).text
    assert "Our copy hasn't been deleted yet." in page and "Secrets in the code" not in page
    without = data.model_copy(update={"code": None})
    assert "What was read of the code" not in pages.technical(without)
    assert "Secrets in the code" not in pages.report(without)


def test_code_places_only_for_option_2() -> None:
    data = sample()
    assert data.score
    one = data.score.model_copy(update={
        "result": data.score.result.model_copy(update={"option": "product_docs"})
    })  # fmt: skip
    assert "In the code" not in pages.technical(data.model_copy(update={"score": one}))


def test_the_overview() -> None:
    page = PAGES["projects"]
    rows = [re.sub(r"\s+", " ", Page(row).text)
            for row in re.findall(r"<tr>.*?</tr>", page, re.DOTALL)[1:]]  # fmt: skip
    names = [one.project for one in overview()]
    assert [name for row, name in zip(rows, names, strict=True) if row.startswith(name)] == names
    archive, lab, parking, clinic, staff, rota = rows
    assert "94 of 100, Strong" in archive and "25 points up" in archive
    assert "39 of 100, Stop and fix (draft)" in lab and "because the tests changed" in lab
    assert "Paused" in parking and "of 100" not in parking
    assert "This is the first check" in clinic and "Expired" in clinic
    assert "Incomplete" in staff and "of 100" not in staff
    assert "Not checked" in rota and "Draft" in rota
    assert "The scores aren't a ranking" in page and "different rules or tests" in page
    assert page.count('href="/projects/P-') == 1  # only what this person may open
    same = [one for one in overview() if one.tests_version != "d4e5f6"]
    assert "different rules or tests" not in pages.projects(same, set(), LEADER)


@pytest.mark.parametrize(
    ("change", "words"),
    [(1, "1 point up"), (-1, "1 point down"), (-12, "12 points down"), (0, "No change")],
)
def test_changes_in_words(change: int, words: str) -> None:
    one = overview()[0].model_copy(update={"change": change})
    assert f"<td>{words}</td>" in pages.projects([one], set(), LEADER)


def test_notes_for_the_reader() -> None:
    data = sample()
    assert data.score
    for name, page in {"draft": "This is a draft.", "changed": "The findings have changed",
                       "texts": "haven't been checked by a security reviewer"}.items():  # fmt: skip
        assert page not in PAGES["report, full"]
        draft = result(found("low", state="proven"))
        more = {
            "draft": {"score": data.score.model_copy(update={"result": draft})},
            "changed": {"changed_since": True}, "texts": {"plain_not_approved": "not approved"},
        }[name]  # fmt: skip
        assert page in pages.report(data.model_copy(update=more))
    for name in ("report, deleted", "technical, deleted"):
        assert "Only this summary is left" in PAGES[name]
        assert "What to fix first" not in PAGES[name] and "Open problems" not in PAGES[name]
    for name in ("report, nothing", "technical, nothing"):
        assert "available. No score has been calculated yet." in PAGES[name]


# P2: every number is the stored one


def saved(made: object) -> SavedScore:
    return SavedScore.model_validate({
        "project": "x", "run_id": "R-1", "at": AT, "rules_digest": RULES.digest, "result": made,
    })  # fmt: skip


SEVERITY = st.sampled_from(["critical", "high", "medium", "low"])
AREA = st.sampled_from(["RBAC", "SQLI", "JWT"])
HOW = st.sampled_from(["completed", "completed", "completed", "missing", "not_applicable"])


@settings(max_examples=60, deadline=None)
@given(
    st.lists(st.tuples(SEVERITY, AREA), max_size=6),
    st.dictionaries(st.sampled_from(["RBAC-02", "SQLI-03", "JWT-07", "JWT-08"]), HOW),
)
def test_every_number_is_the_stored_one(
    problems: list[tuple[str, str]], endings: dict[str, How]
) -> None:
    findings = [found(severity, area, name=f"F-{n}") for n, (severity, area) in enumerate(problems)]
    tests = tuple(one.model_copy(update={"how": endings.get(one.entry_id, one.how)})
                  for one in covered().tests)  # fmt: skip
    coverage = covered().model_copy(update={"tests": tests})
    try:
        made = result(*findings, coverage=coverage)
    except ScoreError:
        return
    data = ReportData(project="x", project_id="P-1", score=saved(made), main_reason="reason")
    for page in (pages.report(data), pages.technical(data)):
        shown = re.search(r'<p class="number">(\w+)', page)
        assert shown and shown[1] == ("Incomplete" if made.total is None else str(made.total))
        assert f"<dd>{made.completed} of {made.counted} (" in page
        assert re.findall(r"<td>(\d+) of (\d+)</td>", page) == [
            (str(one.points), str(one.weight)) for one in made.areas if one.applies
        ]
        if made.total is not None:
            assert f'<p class="label">{made.label}' in page
        if made.limit and made.raw is not None and made.raw > made.limit.most:
            assert f"Together that is {made.raw} of 100" in page
    line = ProjectSummary.model_validate({
        "project": "x", "project_id": "P-1", "status": made.status, "total": made.total,
        "label": made.label, "completed": made.completed, "counted": made.counted,
        "option": made.option, "checked_at": AT, "rules_version": 1,
    })  # fmt: skip
    total = f"<strong>{made.total}</strong> of 100, {made.label}"
    assert (total in pages.projects([line], set(), "x")) == (made.total is not None)


def test_a_share_is_never_rounded_up() -> None:
    made = result(coverage=covered(JWT_08="missing"))
    assert "22 of 23 (95.6%)" in pages.report(
        ReportData(project="x", project_id="P-1", score=saved(made), main_reason="x")
    )  # 95.65


# P1: the overview has no details


def test_the_overview_never_shows_details(tmp_path: Path) -> None:
    world = ReportWorld(tmp_path)
    world.accounts()
    [finding] = world.check(without=["JWT-08"])
    [one] = world.report().findings
    assert one.test
    evidence = one.proofs[0].evidence
    assert evidence
    secrets = {
        finding.id, finding.entry_id, *finding.endpoints, finding.reviewer, one.plain.name,
        one.plain.could_happen, one.plain.ask_for, one.test.title, finding.proofs[0].claim,
        finding.proofs[0].reason, "held", world.report().main_reason, world.live.run,
        world.live.consent_id, "critical", *(e.reply for e in evidence.exchanges if e.reply),
    }  # fmt: skip
    for name in (LEADER, LEAD, OWNER):
        text = world.browser(name).get("/projects").text
        assert CLINIC in text and "39" in text
        assert not [secret for secret in secrets if secret and str(pages.shown(secret)) in text]


# Hostile text


def test_text_from_outside_stays_text() -> None:
    data = sample()
    one, *rest = data.findings
    assert data.score and one.proofs[0].evidence
    evidence = one.proofs[0].evidence
    exchange = evidence.exchanges[0].model_copy(update={"request": EVIL, "reply": EVIL,
                                                        "body": EVIL})  # fmt: skip
    proof = one.proofs[0].model_copy(update={
        "endpoint": EVIL, "claim": EVIL, "reason": EVIL, "accounts": (EVIL,),
        "evidence": evidence.model_copy(update={
            "exchanges": (exchange,),
            "versions": evidence.versions.model_copy(update={"product": EVIL}),
        }),
    })  # fmt: skip
    hostile = one.model_copy(update={
        "endpoints": (EVIL,), "proofs": (proof,), "reviewer": EVIL, "review": EVIL,
        "code": (CodePlace(file=EVIL, line=1, commit="0" * 40),),
    })  # fmt: skip
    assert data.code
    code = data.code.model_copy(update={
        "not_inspected": (EVIL,), "secrets": (Secret(kind=EVIL, file=EVIL, line=1),),
        "leads": tuple(one.model_copy(update={"file": EVIL, "reason": EVIL,
                                              "suggested_test": EVIL}) for one in data.code.leads),
    })  # fmt: skip
    result_ = data.score.result.model_copy(update={"waiting": (EVIL,), "status": "draft"})
    changed = data.model_copy(update={
        "project": EVIL, "findings": (hostile, *rest), "main_reason": EVIL, "code": code,
        "score": data.score.model_copy(update={"result": result_}),
        "tests": tuple(t.model_copy(update={"ending": EVIL, "reason": EVIL, "known": False})
                       for t in data.tests),
        "others": tuple(o.model_copy(update={"reason": EVIL}) for o in data.others),
    })  # fmt: skip
    line = overview()[0].model_copy(update={"project": EVIL})
    made = [
        pages.report(changed, EVIL), pages.technical(changed, EVIL),
        pages.report(changed, download=True), pages.technical(changed, download=True),
        pages.projects([line], {line.project_id}, EVIL), pages.projects([line], set(), EVIL),
    ]  # fmt: skip
    for page in made:
        assert "&lt;script&gt;" in page and "<script" not in page.casefold()
        assert "\x1b" not in page and "\u202e" not in page and "\\x1b[2J" in page
        assert "{{ 7 * 7 }}" in page
        for _, attributes in Page(page).tags:
            assert not [name for name in attributes if name.startswith("on")]


def test_no_page_loads_anything_or_has_a_script() -> None:
    for name, page in PAGES.items():
        assert "<script" not in page and "src=" not in page, name
        links = [one["href"] or "" for one in Page(page).all("link")]
        assert links == ([] if "download" in name else ["/style.css"])


def test_a_download_has_the_whole_style() -> None:
    """The style goes through the same escaping as everything else."""
    assert f"<style>{pages.STYLE}</style>".replace("\n</style>", "</style>") in PAGES[
        "report, download"
    ].replace("\n</style>", "</style>")


# For everyone


@pytest.mark.parametrize("name", PAGES)
def test_a_screen_reader_can_use_it(name: str) -> None:
    page = Page(PAGES[name])
    assert page.all("html") == [{"lang": "en"}] and len(page.all("main")) == 1
    assert [word for tag, word in page.words if tag == "title"][0].endswith("- ProvenScan")
    levels = [int(tag[1]) for tag, _ in page.tags if re.fullmatch(r"h[1-6]", tag)]
    assert levels[0] == 1 and levels.count(1) == 1
    assert all(new <= old + 1 for old, new in zip(levels, levels[1:], strict=False))
    assert all(one.get("scope") in ("col", "row") for one in page.all("th"))
    ids = [attrs["id"] for _, attrs in page.tags if "id" in attrs]
    assert len(ids) == len(set(ids))
    labels = {one["for"] for one in page.all("label")}
    assert {one["id"] for one in page.all("input")} == labels
    for one in page.all("a"):
        target = one["href"] or ""
        assert target.startswith(("/", "https://")) or target.removeprefix("#") in ids
    regions = [one for _, one in page.tags if one.get("role") == "region"]
    assert all(one.get("aria-label") and one.get("tabindex") == "0" for one in regions)
    assert len(regions) == len(page.all("table"))  # wide tables can be scrolled with the keyboard


def _light(colour: str) -> float:
    parts = [int(colour[n : n + 2], 16) / 255 for n in (1, 3, 5)]
    red, green, blue = (p / 12.92 if p <= 0.04045 else ((p + 0.055) / 1.055) ** 2.4 for p in parts)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


@pytest.mark.parametrize("theme", [0, 1])
def test_text_is_easy_to_see_in_both_themes(theme: int) -> None:
    blocks = re.findall(r":root \{(.*?)\}", pages.STYLE, re.DOTALL)
    colours = dict(re.findall(r"--(\w+): (#[0-9a-f]{6})", blocks[theme]))
    assert len(colours) == 11
    pairs = [(text, ground) for text in ("ink", "quiet", "link", "bad", "warn", "mild", "good")
             for ground in ("paper", "soft")] + [("ink", "note")]  # fmt: skip
    for text, ground in pairs:
        low, high = sorted((_light(colours[text]), _light(colours[ground])))
        assert (high + 0.05) / (low + 0.05) >= 4.5, (text, ground)


def test_the_id_of_a_project_does_not_tell_its_name() -> None:
    assert re.fullmatch(r"P-[0-9a-f]{12}", project_id(PROJECT))
