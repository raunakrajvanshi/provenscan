"""A lead names the right pages, and only a proof on the product changes what it's worth."""

from pathlib import Path
from textwrap import dedent

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.code_inspection.leads import Lead, Proven, alike, count, new_lead, settle, suggest
from provenscan.code_inspection.routes import Pages
from provenscan.code_inspection.snapshot import Snapshot, take
from provenscan.consent.models import CodeScope
from provenscan.core.recipe import shape
from provenscan.library.catalogue import ENTRY_IDS
from tests.code_world import commit

COMMIT = "c" * 40
NOTES = """
    PREFIX = "/api"
    router = APIRouter(prefix=PREFIX + "/notes")


    @router.get("/{note_id}")
    def one(note_id):
        return service.load_note(note_id)


    @router.api_route("/{note_id}/copy", methods=["POST", "PUT"])
    def copy_it(note_id):
        return service.load_note(note_id)


    @app.route("/plain/<int:n>")
    def flask_style(n):
        row = 1  # mark: flask
        return row


    @app.get(f"{PREFIX}/lone")
    def lone():
        return one(1)  # another page, whose lines stay its own


    @app.get(SOMEWHERE + "/unknown")
    def unknown():
        return 2  # mark: unknown


    @app.on_event("startup")
    def begin():
        return 3  # mark: event
"""
SERVICE = """
    class Notes:
        def load_note(self, note_id):
            return self.fetch_row(note_id)  # mark: direct

        def fetch_row(self, note_id):
            row = 2
            return db.one(QUERY, note_id)  # mark: deeper

        def lonely(self):
            return 5  # mark: unused


    QUERY = "SELECT 1"  # mark: constant
"""


def copy(folder: Path, files: dict[str, str]) -> Snapshot:
    digest = commit(folder / "project", {k: dedent(v).lstrip() for k, v in files.items()})
    scope = CodeScope(repository=str(folder / "project"), commit=digest, folders=(".",))
    return take(scope, folder / "copy")


def line(text: str, mark: str) -> int:
    return next(n for n, one in enumerate(text.split("\n"), 1) if one.endswith(f"mark: {mark}"))


def test_pages_are_followed_from_the_address_to_the_line(tmp_path: Path) -> None:
    made = copy(tmp_path, {"a/notes.py": NOTES, "b/service.py": SERVICE, "c/bad.py": "def (:\n"})
    pages = Pages(made)
    notes = ("GET /api/notes/{note_id}",
             "POST /api/notes/{note_id}/copy", "PUT /api/notes/{note_id}/copy")  # fmt: skip
    assert pages.endpoints == tuple(sorted((*notes, "GET /api/lone", "GET /plain/<int:n>")))
    service = made.read("b/service.py")
    for mark in ("direct", "deeper", "constant"):
        assert pages.at("b/service.py", line(service, mark)) == notes, mark
    assert pages.at("b/service.py", line(service, "unused")) == ()
    text = made.read("a/notes.py")
    # The name `row` is used in both files, but it's only known inside its own function.
    assert pages.at("a/notes.py", line(text, "flask")) == ("GET /plain/<int:n>",)
    assert pages.at("a/notes.py", line(text, "unknown")) == ()
    assert pages.at("a/notes.py", line(text, "event")) == ()
    assert pages.at("missing.py", 1) == pages.at("c/bad.py", 1) == ()


def test_a_page_never_goes_on_into_another_page(tmp_path: Path) -> None:
    text = """
        @app.get("/first")
        def first():
            return second()

        @app.get("/second")
        def second():
            return look_up()

        def look_up():
            return 1  # mark: shared
    """
    made = copy(tmp_path, {"a.py": text})
    assert Pages(made).at("a.py", line(made.read("a.py"), "shared")) == ("GET /second",)


@pytest.mark.parametrize(
    "written",
    ["GET /notes/{id}", "get /notes/<int:n>", "GET /notes/:id", "GET /notes/{note_id}/",
     "GET /notes/<n>"],
)  # fmt: skip
def test_the_same_page_has_one_shape_however_its_written(written: str) -> None:
    assert shape(written) == "GET /notes/{}"
    assert shape("GET /") == "GET /" and shape("GET /notes/7") == "GET /notes/7"


def lead(n: int, entry: str, *pages: str, line: int = 0) -> Lead:
    return new_lead(n, entry, "src/a.py", line or n, "it looks wrong", pages, "rule", alike(entry))


def test_a_lead_has_everything_that_a_developer_needs() -> None:
    one = lead(1, "SQLI-01", "GET /a")
    assert (one.id, one.entry_id, one.file, one.line) == ("L-1", "SQLI-01", "src/a.py", 1)
    assert one.reason and one.suggested_test == "Carry out SQLI-01 on GET /a."
    assert one.also == ("SQLI-02", "SQLI-03") and one.status == "new"
    assert str(one) == "L-1 SQLI-01 src/a.py:1 (GET /a): it looks wrong"
    many = tuple(f"GET /{n}" for n in range(8))
    assert suggest("JWT-06", many).endswith("GET /4 and 3 more pages.")
    assert "and 3 more" in str(lead(1, "JWT-06", *many))
    assert suggest("JWT-06", ()).startswith("Find the page")


def test_a_proof_confirms_the_lead_for_its_page() -> None:
    leads = [lead(1, "RBAC-01", "GET /notes/{id}"), lead(2, "RBAC-01", "GET /bills/{id}")]
    done, links = settle(leads, [Proven("F-1", "RBAC-01", ("GET /notes/{note_id}",))], COMMIT)
    assert [one.status for one in done] == ["confirmed", "needs_review"]
    assert [(p.file, p.line, p.commit) for p in links["F-1"]] == [("src/a.py", 1, COMMIT)]
    assert count(done) == {"confirmed": 1, "needs_review": 1}


@pytest.mark.parametrize(
    ("entry", "page"),
    [("RBAC-05", "GET /notes/{id}"), ("RBAC-01", "PUT /notes/{id}"), ("RBAC-01", "GET /x")],
)
def test_a_proof_of_something_else_confirms_nothing(entry: str, page: str) -> None:
    done, links = settle(
        [lead(1, "RBAC-01", "GET /notes/{id}")], [Proven("F", entry, (page,))], "c"
    )
    assert links == {} and done[0].status == "needs_review"


def test_loopholes_that_look_the_same_in_the_code_count_for_each_other() -> None:
    done, links = settle(
        [lead(1, "SQLI-01", "GET /a")], [Proven("F", "SQLI-03", ("GET /a",))], COMMIT
    )
    assert links and done[0].status == "confirmed"
    assert (
        settle([lead(1, "SQLI-01", "GET /a")], [Proven("F", "SQLI-04", ("GET /a",))], COMMIT)[1]
        == {}
    )


def test_code_that_every_page_shares_is_only_blamed_if_nothing_nearer_fits() -> None:
    shared = lead(1, "JWT-06", *(f"GET /{n}" for n in range(9)))
    near = lead(2, "JWT-06", "GET /3")
    found = [Proven("F", "JWT-06", ("GET /3",))]
    done, links = settle([shared, near], found, COMMIT)
    assert [one.status for one in done] == ["needs_review", "confirmed"]
    assert [p.line for p in links["F"]] == [2]
    assert settle([shared], found, COMMIT)[0][0].status == "confirmed"


def test_a_lead_without_a_page_is_never_confirmed() -> None:
    done, links = settle([lead(1, "RBAC-01")], [Proven("F", "RBAC-01", ())], COMMIT)
    assert links == {} and done[0].status == "needs_review"


pages_ = st.lists(st.sampled_from(["GET /a", "GET /b/{x}", "GET /b/{y}", "PUT /c"]), max_size=3)
entries = st.sampled_from(ENTRY_IDS[:6])


@given(st.lists(st.tuples(entries, pages_), max_size=8), st.lists(st.tuples(entries, pages_)))
def test_settling_only_ever_changes_the_status(
    made: list[tuple[str, list[str]]], proven: list[tuple[str, list[str]]]
) -> None:
    leads = [lead(n, entry, *pages) for n, (entry, pages) in enumerate(made, 1)]
    findings = [Proven(f"F-{n}", entry, tuple(p)) for n, (entry, p) in enumerate(proven)]
    done, links = settle(leads, findings, COMMIT)
    assert [one.model_copy(update={"status": "new"}) for one in done] == leads
    linked = {place.line for places in links.values() for place in places}
    assert linked == {one.line for one in done if one.status == "confirmed"}
    assert "new" not in {one.status for one in done}
    assert settle(done, findings, COMMIT) == (done, links)
