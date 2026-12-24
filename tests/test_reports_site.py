"""The site: who may open what, what is written down, and how signing in works."""

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from provenscan.reports.cleanup import Cleanup
from provenscan.reports.data import project_id
from provenscan.reports.site import HEADERS, make_site
from tests.consent_samples import LEAD, OWNER
from tests.report_world import (
    DEVELOPER,
    LEADER,
    OTHER,
    PASSWORD,
    PROJECT,
    STRANGER,
    ReportWorld,
    at,
)

PAGES = ("report", "report/download", "technical", "technical/download")
OPEN = {"/style.css", "/sign-in", "/sign-out", "/"}


@pytest.fixture(scope="module")
def shared(tmp_path_factory: pytest.TempPathFactory) -> ReportWorld:
    """For tests that only look."""
    world = ReportWorld(tmp_path_factory.mktemp("site"))
    world.accounts()
    world.check(without=["JWT-08"])
    world.permission(OTHER, owner="Someone Else")
    return world


@pytest.fixture
def world(tmp_path: Path) -> ReportWorld:
    """For tests that change something."""
    world = ReportWorld(tmp_path)
    world.accounts()
    return world


def last(world: ReportWorld) -> tuple[str, str, str]:
    entry = world.people.views()[-1]
    return entry.by, entry.action, entry.body["project"]


# Who may open what


def test_no_page_was_left_out_here(shared: ReportWorld) -> None:
    """A new route needs a row in the access test."""
    site = make_site(shared.reports, shared.people)
    paths = {getattr(route, "path", "") for route in site.routes}
    assert paths == OPEN | {"/projects"} | {f"/projects/{{wanted}}/{page}" for page in PAGES}


@pytest.mark.parametrize("page", PAGES)
@pytest.mark.parametrize(
    ("name", "status"),
    [(OWNER, 200), (DEVELOPER, 200), (LEAD, 200), (LEADER, 404), (STRANGER, 404), ("", 303)],
)
def test_access_to_details(shared: ReportWorld, name: str, page: str, status: int) -> None:
    before = len(shared.people.views())
    answer = shared.browser(name).get(at(page))
    assert answer.status_code == status
    assert (PROJECT in answer.text) == (status == 200)
    if status == 303:
        assert answer.headers["location"] == "/sign-in" and not answer.text
        assert len(shared.people.views()) == before
        return
    kind, _, download = page.partition("/")
    what = f"{'download' if download else 'view'} {kind}"
    assert last(shared) == (name, what if status == 200 else f"refused: {what}", PROJECT)
    assert ("content-disposition" in answer.headers) == (status == 200 and bool(download))


@pytest.mark.parametrize(
    ("name", "sees", "opens"),
    [
        (OWNER, {PROJECT}, True), (DEVELOPER, {PROJECT}, True), (LEAD, {PROJECT, OTHER}, True),
        (LEADER, {PROJECT, OTHER}, False), (STRANGER, set[str](), False),
    ],
)  # fmt: skip
def test_access_to_totals(shared: ReportWorld, name: str, sees: set[str], opens: bool) -> None:
    page = shared.browser(name).get("/projects")
    assert page.status_code == 200 and last(shared) == (name, "view projects", "")
    assert {one for one in (PROJECT, OTHER) if one in page.text} == sees
    assert (at("report") in page.text) == opens
    assert ("no project here that you may see" in page.text) == (not sees)


def test_totals_need_a_sign_in(shared: ReportWorld) -> None:
    for path in ("/projects", "/"):
        assert shared.browser().get(path).status_code == 303


def test_a_forbidden_project_looks_like_an_unknown_one(shared: ReportWorld) -> None:
    """Otherwise a stranger could find out which projects are being tested."""
    browser = shared.browser(STRANGER)
    forbidden, unknown = browser.get(at("report")), browser.get(at("report", "no such project"))
    odd = browser.get("/projects/%3Cscript%3E/report")
    assert forbidden.text == unknown.text == odd.text
    assert forbidden.status_code == unknown.status_code == odd.status_code == 404
    assert forbidden.headers == unknown.headers == odd.headers


def test_a_download_stands_alone(shared: ReportWorld) -> None:
    for page in ("report", "technical"):
        answer = shared.browser(OWNER).get(at(f"{page}/download"))
        name = f"provenscan-{page}-{project_id(PROJECT)}.html"
        assert answer.headers["content-disposition"] == f'attachment; filename="{name}"'
        assert 'href="/' not in answer.text and "<form" not in answer.text


# What is written down


def test_without_a_log_nothing_is_shown(
    world: ReportWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser = world.browser(OWNER)

    def full(*_: object) -> None:
        raise OSError("disk full at /private/place")

    monkeypatch.setattr(world.people, "log", full)
    for path in ("/projects", *(at(page) for page in PAGES)):
        answer = browser.get(path)
        assert answer.status_code == 503 and PROJECT not in answer.text
        assert "disk" not in answer.text and "available right now" in answer.text
    refused = world.browser().post("/sign-in", data={"name": OWNER, "password": PASSWORD})
    assert refused.status_code == 503 and "set-cookie" not in refused.headers


def test_a_view_is_logged_even_if_the_page_then_fails(world: ReportWorld) -> None:
    world.check()
    browser = world.browser(OWNER)
    world.ledger().forget(world.live.run)
    answer = browser.get(at("report"))
    assert answer.status_code == 503 and world.live.run not in answer.text
    assert last(world) == (OWNER, "view report", PROJECT)


def test_an_altered_log_closes_the_site(world: ReportWorld) -> None:
    import sqlite3

    browser = world.browser(OWNER)
    with sqlite3.connect(world.folder / "reports.db") as db:
        db.execute("DROP TRIGGER history_no_update")
        db.execute("UPDATE history SET by = 'x' WHERE action = 'sign in'")
    assert browser.get("/projects").status_code == 503


# Signing in and out


def test_the_cookie_is_protected(world: ReportWorld) -> None:
    answer = world.browser().post("/sign-in", data={"name": OWNER, "password": PASSWORD})
    cookie = answer.headers["set-cookie"]
    assert answer.headers["location"] == "/projects" and last(world) == (OWNER, "sign in", "")
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "Max-Age=28800" in cookie
    token = cookie.partition("=")[2].partition(";")[0]
    assert len(token) >= 43 and token not in str(world.doors)


def test_wrong_sign_ins(world: ReportWorld) -> None:
    browser, texts = world.browser(), set[str]()
    for fields in ({"name": OWNER, "password": "wrong"}, {"name": "Nobody", "password": PASSWORD},
                   {"name": OWNER}, {}):  # fmt: skip
        answer = browser.post("/sign-in", data=fields)
        assert answer.status_code == 401 and "set-cookie" not in answer.headers
        texts.add(answer.text)
        assert last(world) == ("nobody", "wrong sign-in", "")  # a typed name may be a password
    assert len(texts) == 1
    assert browser.get("/projects").status_code == 303


def test_five_wrong_tries_close_the_door_for_a_while(world: ReportWorld) -> None:
    browser = world.browser()

    def attempt(name: str = OWNER, password: str = "wrong") -> int:
        return browser.post("/sign-in", data={"name": name, "password": password}).status_code

    assert [attempt() for _ in range(6)] == [401] * 5 + [429]
    assert attempt("olive owner ", PASSWORD) == 429 and attempt(LEAD, PASSWORD) == 303
    world.live.wait(299)
    assert attempt(OWNER, PASSWORD) == 429
    world.live.wait(2)
    assert attempt(OWNER, PASSWORD) == 303
    assert [attempt() for _ in range(6)] == [401] * 5 + [429]  # the count began again


def test_many_names_are_limited_together(
    world: ReportWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    def wrong(*_: str) -> None:
        return

    monkeypatch.setattr(world.people, "sign_in", wrong)  # the real one is slow on purpose
    browser = world.browser()
    codes = [browser.post("/sign-in", data={"name": f"N{n}", "password": "x"}).status_code
             for n in range(51)]  # fmt: skip
    assert codes == [401] * 50 + [429]


def test_a_session_ends(world: ReportWorld) -> None:
    browser = world.browser(OWNER)
    world.live.wait(8 * 3600 - 1)
    assert browser.get("/projects").status_code == 200
    world.live.wait(1)
    assert browser.get("/projects").status_code == 303

    browser = world.browser(OWNER)
    cookies = dict(browser.cookies)
    assert browser.post("/sign-out").headers["location"] == "/sign-in"
    browser.cookies.update(cookies)  # a copied cookie doesn't work any more either
    assert browser.get("/projects").status_code == 303

    browser = world.browser(OWNER)
    world.people.remove_account(OWNER, LEAD)
    assert browser.get("/projects").status_code == 303


def test_an_invented_cookie_opens_nothing(shared: ReportWorld) -> None:
    for value in ("", "x", OWNER):
        browser = shared.browser()
        browser.cookies.set("provenscan", value)
        assert browser.get(at("report")).status_code == 303


def test_rights_are_checked_for_every_page(world: ReportWorld) -> None:
    """Not only at the sign-in."""
    browser = world.browser(DEVELOPER)
    assert browser.get(at("report")).status_code == 200
    world.people.set_developer(PROJECT, DEVELOPER, OWNER, allowed=False)
    assert browser.get(at("report")).status_code == 404


# Requests from elsewhere


def test_forms_of_other_sites_are_refused(world: ReportWorld) -> None:
    fields = {"name": OWNER, "password": PASSWORD}
    for origin in ("http://evil.test", "null", "http://127.0.0.1:1234"):
        answer = world.browser().post("/sign-in", data=fields, headers={"Origin": origin})
        assert answer.status_code == 400 and "set-cookie" not in answer.headers
    right = {"Origin": "http://127.0.0.1"}
    assert world.browser().post("/sign-in", data=fields, headers=right).status_code == 303
    browser = world.browser(OWNER)
    browser.post("/sign-out", headers={"Origin": "http://evil.test"})
    assert [who for who, _ in world.doors._open.values()].count(OWNER) == 2  # pyright: ignore[reportPrivateUsage]


def test_a_huge_form_is_refused(world: ReportWorld) -> None:
    answer = world.browser().post("/sign-in", data={"name": OWNER, "password": "x" * 5000})
    assert answer.status_code == 400 and len(world.people.views()) == 0


@pytest.mark.parametrize("host", ["evil.test", "127.0.0.1.evil.test", ""])
def test_only_this_computer_is_a_host(shared: ReportWorld, host: str) -> None:
    """Otherwise another site could point its own name at this one."""
    answer = shared.browser().get("/sign-in", headers={"Host": host})
    assert answer.status_code == 400 and "password" not in answer.text


def test_every_answer_has_strict_headers(shared: ReportWorld) -> None:
    browser = shared.browser(STRANGER)
    answers = [
        browser.get("/projects"), browser.get(at("report")), browser.get("/nowhere"),
        browser.get("/style.css"), browser.delete("/projects"), shared.browser().get("/projects"),
        browser.get("/sign-in", headers={"Host": "evil.test"}),
    ]  # fmt: skip
    assert [one.status_code for one in answers] == [200, 404, 404, 200, 405, 303, 400]
    for answer in answers:
        assert answer.headers.items() >= {k.lower(): v for k, v in HEADERS.items()}.items()
    assert "script-src" not in HEADERS["Content-Security-Policy"]
    assert HEADERS["Content-Security-Policy"].startswith("default-src 'none'")


# The hourly deletion


class Counted(Cleanup):
    def __init__(self, fail: bool) -> None:
        self.runs, self.fail = 0, fail

    def run(self) -> list[str]:
        self.runs += 1
        if self.fail:
            raise OSError("no")
        return ["traces: 1"]


@pytest.fixture(params=[False, True])
def counted(request: pytest.FixtureRequest) -> Generator[Counted]:
    yield Counted(request.param)


def test_the_site_deletes_again_and_again(
    world: ReportWorld, counted: Counted, caplog: pytest.LogCaptureFixture
) -> None:
    """A failure is logged. It doesn't stop the site or the next try."""
    import time

    site = make_site(world.reports, world.people, counted, every=0.01)
    with TestClient(site, "http://127.0.0.1") as browser:
        for _ in range(200):
            if counted.runs > 2:
                break
            time.sleep(0.01)
        assert browser.get("/sign-in").status_code == 200
    assert counted.runs > 2
    assert ("couldn't be deleted" if counted.fail else "deleted, as agreed: traces") in caplog.text
