"""The site. It only shows things, writes down who saw what, and deletes what is due."""

import asyncio
import hashlib
import logging
import secrets
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from urllib.parse import parse_qs

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from provenscan.reports import pages
from provenscan.reports.cleanup import Cleanup
from provenscan.reports.data import Reports, project_id
from provenscan.reports.people import People

COOKIE, SIGNED_IN_FOR = "provenscan", 8 * 3600
MOST_TRIES, WAIT = 5, 300
LONGEST_FORM = 4096
HOSTS = ["127.0.0.1", "localhost"]
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self';"
    " frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
_log = logging.getLogger(__name__)


@dataclass
class Doors:
    """Who is signed in, and who has tried too often. Only in memory, so a restart signs all out."""

    clock: Callable[[], float] = time.time
    _open: dict[str, tuple[str, float]] = field(default_factory=dict[str, tuple[str, float]])
    _tries: list[tuple[str, float]] = field(default_factory=list[tuple[str, float]])

    @staticmethod
    def _digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def enter(self, name: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        self._open = {one: kept for one, kept in self._open.items() if kept[1] > now}
        self._open[self._digest(token)] = (name, now + SIGNED_IN_FOR)
        return token

    def who(self, token: str) -> str:
        name, until = self._open.get(self._digest(token), ("", 0.0))
        return name if until > self.clock() else ""

    def leave(self, token: str) -> None:
        self._open.pop(self._digest(token), None)

    def may_try(self, name: str) -> bool:
        """At most 5 tries in 5 minutes for each name, and 10 times that for all together."""
        now, key = self.clock(), name.casefold().strip()
        self._tries = [one for one in self._tries if one[1] > now - WAIT]
        if (
            len(self._tries) >= 10 * MOST_TRIES
            or [n for n, _ in self._tries].count(key) >= MOST_TRIES
        ):
            return False
        self._tries.append((key, now))
        return True

    def worked(self, name: str) -> None:
        key = name.casefold().strip()
        self._tries = [one for one in self._tries if one[0] != key]


def _not_found(viewer: str) -> HTMLResponse:
    """The same words for an unknown project and for a forbidden one."""
    text = "There is no such page, or you may not see it."
    return HTMLResponse(pages.message("Not found", text, viewer), 404)


def make_site(
    reports: Reports, people: People, cleanup: Cleanup | None = None, doors: Doors | None = None,
    every: float = 3600,
) -> FastAPI:  # fmt: skip
    doors = doors or Doors()

    async def clean_up() -> None:
        while cleanup:
            try:
                for note in await run_in_threadpool(cleanup.run):
                    _log.warning("deleted, as agreed: %s", note)
            except Exception:
                _log.exception("details whose time is over couldn't be deleted")
            await asyncio.sleep(every)

    @asynccontextmanager
    async def life(_: FastAPI) -> AsyncGenerator[None]:
        task = asyncio.create_task(clean_up())
        yield
        task.cancel()

    site = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)
    site.add_middleware(TrustedHostMiddleware, allowed_hosts=HOSTS)

    @site.middleware("http")
    async def add_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        try:
            response = await call_next(request)
        except Exception:  # what went wrong is for the log, and not for the reader
            _log.exception("a page couldn't be made")
            text = "This page isn't available right now. Please tell the security team."
            response = HTMLResponse(pages.message("Not available", text), 503)
        response.headers.update(HEADERS)
        return response

    @site.exception_handler(HTTPException)
    async def refuse(request: Request, error: HTTPException) -> Response:
        return HTMLResponse(_not_found(viewer(request)).body, error.status_code)

    def viewer(request: Request) -> str:
        """The person who is signed in. Someone whose account was removed isn't any more."""
        name = doors.who(request.cookies.get(COOKIE, ""))
        return name if name and people.exists(name) else ""

    async def form(request: Request) -> dict[str, str] | None:
        """The fields of a form of our own site, or None."""
        origin = request.headers.get("origin")
        if origin and origin != f"{request.url.scheme}://{request.headers.get('host')}":
            return None
        body = b""
        async for part in request.stream():
            body += part
            if len(body) > LONGEST_FORM:
                return None
        return {name: values[0] for name, values in parse_qs(body.decode(errors="replace")).items()}

    @site.get("/style.css")
    def style() -> Response:
        return Response(pages.STYLE, media_type="text/css")

    @site.get("/sign-in")
    def ask() -> Response:
        return HTMLResponse(pages.sign_in())

    @site.post("/sign-in")
    async def sign_in(request: Request) -> Response:
        fields = await form(request)
        if fields is None:
            return HTMLResponse(pages.sign_in("That didn't work. Try again."), 400)
        name = fields.get("name", "")[:200]
        if not doors.may_try(name):
            return HTMLResponse(pages.sign_in("Too many tries. Wait five minutes."), 429)
        known = await run_in_threadpool(people.sign_in, name, fields.get("password", ""))
        await run_in_threadpool(
            people.log, known or "nobody", "sign in" if known else "wrong sign-in"
        )
        if not known:
            return HTMLResponse(pages.sign_in("The name or the password is wrong."), 401)
        doors.worked(name)
        response = RedirectResponse("/projects", 303)
        response.set_cookie(
            COOKIE, doors.enter(known), max_age=SIGNED_IN_FOR, httponly=True, samesite="strict",
            secure=request.url.scheme == "https",
        )  # fmt: skip
        return response

    @site.post("/sign-out")
    async def sign_out(request: Request) -> Response:
        if await form(request) is not None:
            doors.leave(request.cookies.get(COOKIE, ""))
        response = RedirectResponse("/sign-in", 303)
        response.delete_cookie(COOKIE)
        return response

    @site.get("/")
    def start() -> Response:
        return RedirectResponse("/projects", 303)

    @site.get("/projects")
    def projects(request: Request) -> Response:
        if not (name := viewer(request)):
            return RedirectResponse("/sign-in", 303)
        found = reports.summaries()
        mine = {one.project_id for one in found if people.may_open(name, one.project)}
        if not people.sees_all_totals(name):
            found = [one for one in found if one.project_id in mine]
        people.log(name, "view projects")
        return HTMLResponse(pages.projects(found, mine, name))

    def one_project(request: Request, wanted: str, page: str, *, download: bool) -> Response:
        if not (name := viewer(request)):
            return RedirectResponse("/sign-in", 303)
        project = reports.find(wanted)
        what = f"{'download' if download else 'view'} {page}"
        if project is None or not people.may_open(name, project):
            people.log(name, f"refused: {what}", project or "unknown")
            return _not_found(name)
        people.log(name, what, project)  # first, so that nothing is seen without a trace
        make = pages.report if page == "report" else pages.technical
        response = HTMLResponse(make(reports.report(project), name, download=download))
        if download:
            file = f"provenscan-{page}-{project_id(project)}.html"
            response.headers["Content-Disposition"] = f'attachment; filename="{file}"'
        return response

    @site.get("/projects/{wanted}/report")
    def report(request: Request, wanted: str) -> Response:
        return one_project(request, wanted, "report", download=False)

    @site.get("/projects/{wanted}/report/download")
    def report_file(request: Request, wanted: str) -> Response:
        return one_project(request, wanted, "report", download=True)

    @site.get("/projects/{wanted}/technical")
    def technical(request: Request, wanted: str) -> Response:
        return one_project(request, wanted, "technical", download=False)

    @site.get("/projects/{wanted}/technical/download")
    def technical_file(request: Request, wanted: str) -> Response:
        return one_project(request, wanted, "technical", download=True)

    return site
