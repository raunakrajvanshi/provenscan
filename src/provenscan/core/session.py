"""One job: one test, its tools and its limits. A framework only connects this to a model."""

import asyncio
import json
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from time import monotonic, time
from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import ValidationError

from provenscan.checks.jwt.run import JwtChecker, Known
from provenscan.checks.rbac.api import read_api
from provenscan.checks.rbac.run import Checker
from provenscan.checks.rbac.table import load_access
from provenscan.checks.shared import CaseChecker, CheckResult, Sent
from provenscan.checks.sqli.run import SqlChecker
from provenscan.checks.sqli.templates import TemplateSet, body_values, looks_like_command
from provenscan.core import prompts, tools
from provenscan.core.limits import PER_JOB, PER_RUN, Limits, Used, used_by_run
from provenscan.core.planner import CandidateFinding, Ledger
from provenscan.core.recipe import Hints, ProofRecipe, shape
from provenscan.core.runner import CodeReader, CodeRefused, JobStatus, Lessons, RunJob
from provenscan.core.tools import CODE_TOOLS, OFFERED, NotSent, Tool, ToolFault
from provenscan.core.trace import Trace
from provenscan.gateway.models import Forge, GatewayResult, SafeResponse, SignInAttempt
from provenscan.gateway.redaction import Redactor
from provenscan.gateway.tokens import WeakSecrets
from provenscan.library.catalogue import CatalogueEntry, LibraryError

if TYPE_CHECKING:  # searching needs large packages, which only a real run loads
    from provenscan.library.search import Passage

MOST_BODY, MOST_REDIRECT = 6000, 1000
WRONG_TOOLS = "the AI's tools aren't the agreed ones"
MOST_RESULT = 45_000
"""No tool says more at once. Beyond about 50,000 characters, some frameworks put a result in a file
that the AI can't open."""
RATE_TRIES, RATE_PAUSE = 40, 0.5
APPROVAL_SECONDS, APPROVAL_PAUSE = 240, 3
# After one of these, no other test of the run can work either.
_ENDS_RUN = ("stop", "consent")
# Every other way for a model to stop means that its reply wasn't complete.
_GOOD_STOPS = ("end_turn", "tool_use", "stop_sequence")


class Library(Protocol):
    def get(self, entry_id: str) -> CatalogueEntry: ...

    def sql_templates(self) -> TemplateSet: ...

    def weak_secrets(self) -> WeakSecrets: ...

    def search(
        self, query: str, *, project_id: str, kinds: "Collection[Literal['guide', 'project']]"
    ) -> "Sequence[Passage]": ...


@dataclass(frozen=True)
class Run:
    """What every job of one run shares."""

    job: RunJob
    ledger: Ledger
    library: Library
    trace: Trace
    per_job: Limits = PER_JOB
    per_run: Limits = PER_RUN
    since: float = field(default_factory=monotonic)
    pause: Callable[[float], Awaitable[None]] = asyncio.sleep
    clock: Callable[[], float] = time
    known: Known = field(default_factory=Known)
    """What the token tests found out about the pages, so that each one doesn't ask again."""
    lessons: Lessons | None = None
    documents: str = ""
    briefing: str = ""


@dataclass(frozen=True)
class Over:
    status: JobStatus
    reason: str
    evidence: tuple[str, ...] = ()
    ends_run: bool = False


@dataclass(frozen=True)
class _Reply:
    request: str
    response: SafeResponse
    body: str = ""


def _led_here(result: GatewayResult) -> str:
    """If a redirect led to a refused address, show the reply that sent us there."""
    if not (last := result.response):
        return ""
    shown = prompts.untrusted(_text(last, 0, MOST_REDIRECT))
    return f".\nThe reply before it, status {last.status}:\n{shown}"


def _text(response: SafeResponse, start: int, most: int) -> str:
    head = "\n".join(f"{name}: {value}" for name, value in response.headers.items())
    return f"{head}\n\n{response.body[start : start + most]}"


@dataclass(frozen=True)
class _Leftovers:
    """Keeps the list on disk, so it survives if we're cut off."""

    run: Run
    entry: str

    def add(self, text: str) -> None:
        self.run.ledger.add_leftover(self.run.job.run_id, self.entry, text)

    def clear(self, text: str) -> None:
        self.run.ledger.clear_leftover(self.run.job.run_id, self.entry, text)


class JobSession:
    def __init__(self, run: Run, entry: CatalogueEntry) -> None:
        self._run, self.entry = run, entry
        code = run.job.code
        self.instructions = run.briefing
        self.task = prompts.task(
            entry, code.leads(entry.id) if code else None,
            run.lessons.about(entry.id, run.job.app) if run.lessons else (),
        )  # fmt: skip
        self.over: Over | None = None
        self._used, self._turn = Used(), asyncio.Lock()
        self._replies: dict[str, _Reply] = {}
        self._stopped_by_rule = self._tools_agreed = False
        self._faults: set[str] = set()
        self._clean = Redactor().secrets
        calls: dict[str, Callable[[Any], Awaitable[str]]] = {
            "look_up_test": self._look_up_test, "search_library": self._search_library,
            "send_request": self._send_request, "read_evidence": self._read_evidence,
            "compare_replies": self._compare_replies, "list_cases": self._list_cases,
            "check_cases": self._check_cases, "place_route": self._place_route,
            "report_finding": self._report_finding, "finish_test": self._finish_test,
            "code_list": self._code_list, "code_search": self._code_search,
            "code_read": self._code_read, "report_lead": self._report_lead,
        }  # fmt: skip
        self._checker: CaseChecker = self._make_checker(entry.id.partition("-")[0])
        self.tools = tuple(
            Tool(name, text, arguments, calls[name])
            for name, (arguments, text) in (OFFERED | (CODE_TOOLS if code else {})).items()
        )

    @property
    def evidence(self) -> tuple[str, ...]:
        """Every saved reply, which is kept however the job ends."""
        return tuple(self._replies)

    # The model

    def check_tools(self, offered: Iterable[str]) -> bool:
        """Every framework must say which tools the AI is really offered, before any can be used.

        One too many could reach the network or this computer without the safety gateway, and it
        would be there in every other test too. So anything but the agreed list ends the run."""
        seen, agreed = sorted(offered), sorted(tool.name for tool in self.tools)
        self._tools_agreed = seen == agreed
        if not self._tools_agreed:
            extra = ", ".join(name for name in dict.fromkeys(seen) if name not in agreed) or "none"
            missing = ", ".join(name for name in agreed if name not in seen) or "none"
            self._end(
                "failed", f"{WRONG_TOOLS}, so nothing was started. Extra: {extra}. "
                f"Missing: {missing}", ends_run=True,
            )  # fmt: skip
        return self._tools_agreed

    def may_think(self) -> bool:
        """Ask this before every call to the model. If it's no, the job is over."""
        if not self.over:
            self._check_limits(thinking=True)
        return not self.over

    def thought(
        self, *, input_tokens: int | None, output_tokens: int | None, seconds: float, stop: str,
        text: str = "",
    ) -> None:  # fmt: skip
        """Record one finished call to the model."""
        self._used.model_calls += 1
        self._used.tokens += (input_tokens or 0) + (output_tokens or 0)
        self._run.ledger.spend(
            self._run.job.run_id, self.entry.id, model_calls=1,
            input_tokens=input_tokens or 0, output_tokens=output_tokens or 0,
        )  # fmt: skip
        self._run.trace.add(
            "model call", self.entry.id, input_tokens=input_tokens, output_tokens=output_tokens,
            seconds=round(seconds, 2), stop=stop, text=text,
        )  # fmt: skip
        if not input_tokens or output_tokens is None:  # LangChain makes a 0 of a missing count
            self._end("failed", "the AI provider didn't say how many tokens it used")
        elif stop not in (*_GOOD_STOPS, "refusal"):
            self._end("failed", f"the model's reply was cut off: {stop or 'no reason given'}")

    def refuse(self, why: str) -> None:
        """The model said no. That's the result: nobody rewords it or asks another model."""
        self._end("refused", f"the model refused this test: {why or 'no reason given'}")

    @property
    def case_ids(self) -> list[str]:
        """Where the code points at a page, its cases come first, in case the time runs out."""
        first, _ = self._led()
        return [*first, *(name for name in self._checker.case_ids if name not in first)]

    def _led(self) -> tuple[list[str], list[str]]:
        """The cases on pages that leads from the code name, and named pages without a case."""
        code = self._run.job.code
        pages = code.lead_pages(self.entry.id) if code else frozenset[str]()
        if not pages:
            return [], []
        at = {name: shape(self._checker.endpoint(name)) for name in self._checker.case_ids}
        return [name for name, page in at.items() if page in pages], sorted(pages - {*at.values()})

    def give_up(self, why: str) -> None:
        """End the test without an answer. It counts as not covered."""
        self._end("failed", why)

    def ended(self) -> Over:
        """The framework has stopped. A test that wasn't finished counts as failed."""
        if not self.over:
            self._end("failed", "the AI stopped without finishing the test")
        assert self.over
        return self.over

    def _end(
        self, status: JobStatus, reason: str, evidence: Sequence[str] = (), *,
        ends_run: bool = False,
    ) -> None:  # fmt: skip
        """The AI may have written the reason and the quotes, so secrets come out before saving."""
        if not self.over:
            clean = self._run.trace.clean
            kept = tuple(item if item in self._replies else str(clean(item)) for item in evidence)
            self.over = Over(status, str(clean(reason)), kept or self.evidence, ends_run)

    def _check_limits(self, *, thinking: bool) -> None:
        if name := self._used.reached(self._run.per_job, thinking=thinking):
            self._end("failed", f"the job's limit was reached: {name}")
            return
        whole = used_by_run(self._run.ledger, self._run.job.run_id, self._run.since)
        if name := whole.reached(self._run.per_run, thinking=thinking):
            self._end("failed", f"the run's limit was reached: {name}", ends_run=True)

    # The tools

    async def call(self, name: str, raw: dict[str, Any]) -> str:
        """Run one tool, and always answer with text. One at a time, even if several are asked."""
        async with self._turn:
            if not self.over and not self._tools_agreed:
                self._end("failed", "nobody checked which tools the AI has", ends_run=True)
            if not self.over:
                self._check_limits(thinking=False)
            if self.over:
                return f"This test is over: {self.over.reason}"
            self._used.tool_calls += 1
            self._run.ledger.spend(self._run.job.run_id, self.entry.id, tool_calls=1)
            started, fault = monotonic(), False
            try:
                text = await self._answer(name, raw)
            except ToolFault as error:
                text, fault = f"Error: {error}", True
                self._repeated(name, raw, text)
            self._run.trace.add(
                "tool call", self.entry.id, tool=name, arguments=raw, error=fault,
                seconds=round(monotonic() - started, 2), result=text[: tools.LONGEST_RESULT],
            )  # fmt: skip
            return prompts.shorten(str(self._clean(text)), MOST_RESULT)

    def _repeated(self, name: str, raw: dict[str, Any], text: str) -> None:
        text = text.partition("<untrusted-")[0]  # the mark after this is always new
        key = json.dumps([name, raw, text], sort_keys=True, default=str)
        if key in self._faults:
            self._end("failed", f"the same call to {name} failed twice")
        self._faults.add(key)

    async def _answer(self, name: str, raw: dict[str, Any]) -> str:
        tool = next((tool for tool in self.tools if tool.name == name), None)
        if not tool:
            raise ToolFault(f"there is no tool called {name}")
        try:
            arguments = tool.arguments.model_validate(raw)
        except ValidationError as error:
            wrong = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors())
            raise ToolFault(wrong) from None
        return await tool.call(arguments)

    async def _look_up_test(self, asked: tools.LookUpTest) -> str:
        try:
            return self._run.library.get(asked.entry_id).as_text()
        except LibraryError as error:
            raise ToolFault(str(error)) from None

    async def _search_library(self, asked: tools.SearchLibrary) -> str:
        from provenscan.library.search import for_model

        try:
            found = self._run.library.search(
                asked.query, project_id=self._run.job.app, kinds=[asked.kind]
            )
        except LibraryError as error:
            raise ToolFault(str(error)) from None
        return for_model(found)

    async def _send_request(self, asked: tools.SendRequest) -> str:
        if isinstance(self._checker, SqlChecker):
            values = [asked.path, *asked.query.values(), *asked.query, *asked.headers.values(),
                      *body_values(asked.body)]  # fmt: skip
            if any(map(looks_like_command, values)):
                raise ToolFault(
                    "only code sends database tests, from approved ones. Use check_cases"
                )
        if isinstance(self._checker, JwtChecker) and any(
            name.lower() in ("authorization", "cookie") for name in asked.headers
        ):
            raise ToolFault("only code sends changed tokens. Use check_cases")
        sent = await self._deliver(
            asked.method, asked.path, asked.query, asked.account, asked.headers, asked.body
        )
        if isinstance(self._checker, SqlChecker):
            self._checker.observe(asked.method, asked.path, asked.query, asked.headers)
        return self._show(sent.evidence_id)

    async def _deliver(
        self, method: str, path: str, query: Mapping[str, str], account: str | None,
        headers: Mapping[str, str], body: str | None, *, new_session: bool = False,
        session: str | None = None, attempt: SignInAttempt | None = None,
        keep_token: bool = False, forge: Forge | None = None,
    ) -> Sent:  # fmt: skip
        """The only way out, for the AI's own requests and for the checks."""
        job = self._run.job
        if account and account not in {a.get("alias") for a in job.pack.accounts}:
            raise ToolFault(f"there is no test account called {account}")
        url = tools.address(job.base_url, path, dict(query), job.off_limits)
        sending = dict(headers)
        who = account or (f"session {session}" if session else "a signed-out visitor")
        if attempt:
            who = f"{attempt.account} with the {attempt.password} password{attempt.ending}"
        if forge:
            detail = {"no-signature": forge.spelling, "own-key": forge.via}.get(forge.kind, "")
            who += f" with a changed token ({' '.join([forge.kind, detail]).strip()})"
        if body is not None and "content-type" not in map(str.lower, sending):
            sending["Content-Type"] = "application/json"
        result = await self._ask({
            "run_id": job.run_id, "check_id": self.entry.id, "as_account": account,
            "method": method, "url": url, "headers": sending, "body": body,
            "new_session": new_session, "session": session,
            "attempt": attempt.model_dump() if attempt else None, "keep_token": keep_token,
            "forge": forge.model_dump() if forge else None,
        })  # fmt: skip
        if result.decision != "allowed":
            self._stopped_by_rule = True
            # With a reply, an earlier part was sent, and only a redirect was kept back.
            fault = ToolFault if result.response else NotSent
            if result.decision == "held":
                raise fault(f"nobody has approved this request yet{_led_here(result)}")
            if result.rule in _ENDS_RUN:
                reason = f"the gateway stopped the run: {result.reason}"
                self._end("blocked", reason, ends_run=True)
            raise fault(
                f"the gateway blocked this ({result.rule}): {result.reason}{_led_here(result)}"
            )
        if not result.response or not result.evidence_id:
            raise ToolFault(f"the product didn't answer: {result.reason}")
        reply = _Reply(
            f"{method} {url.removeprefix(job.base_url)} as {who}", result.response, body or ""
        )
        self._replies[result.evidence_id] = reply
        return Sent(
            result.evidence_id, result.response, result.session or "", result.token
        )  # fmt: skip

    # Checks. Code makes the cases, sends them and judges them.

    def _make_checker(self, area: str) -> CaseChecker:
        job = self._run.job
        pack = job.pack
        access = load_access(pack.permissions, pack.accounts, pack.records)

        async def send(
            method: str, path: str, *, query: Mapping[str, str] | None = None,
            headers: Mapping[str, str] | None = None, account: str | None = None,
            body: str | None = None, new_session: bool = False, session: str | None = None,
            attempt: SignInAttempt | None = None, keep_token: bool = False,
            forge: Forge | None = None,
        ) -> Sent:  # fmt: skip
            return await self._deliver(
                method, path, query or {}, account, headers or {}, body,
                new_session=new_session, session=session, attempt=attempt,
                keep_token=keep_token, forge=forge,
            )  # fmt: skip

        routes = [
            route
            for route in read_api(pack.openapi, access)
            if not any(f"{route.path}/".startswith(f"{p.rstrip('/')}/") for p in job.off_limits)
        ]
        left = _Leftovers(self._run, self.entry.id)
        if area == "SQLI":
            templates = self._run.library.sql_templates()
            return SqlChecker(access, routes, pack.openapi, templates, send, left)
        if area == "JWT":
            # Without an approved list, this raises, and the test doesn't run.
            weak = self._run.library.weak_secrets().digest if self.entry.id == "JWT-04" else ""
            return JwtChecker(
                access, routes, pack.openapi, send, left, pause=self._run.pause,
                clock=self._run.clock, known=self._run.known, weak_list=weak,
            )  # fmt: skip
        return Checker(access, routes, send, left, self._run.pause)

    async def _list_cases(self, _: tools.ListCases) -> str:
        checker = self._checker
        known = set(checker.results)
        parts = await checker.sections(self.entry.id)
        for name in [name for name in checker.results if name not in known]:
            self._keep(checker.results[name])  # what this test skips is saved too
        first, without = self._led()
        if first:
            parts = {**parts, "Try these first, because the code points at their pages": first}
        if without:
            parts = {**parts, "The code points at these pages, but no case covers them": without}
        return "\n\n".join(
            f"{title}:\n" + ("\n".join(map(str, lines)) or "none") for title, lines in parts.items()
        )

    async def _place_route(self, asked: tools.PlaceRoute) -> str:
        checker = self._checker
        if not isinstance(checker, Checker):
            raise ToolFault("this is only for the RBAC tests")
        new = checker.place(asked.route, asked.resource, asked.action)
        tried = {case.id for case in checker.cases.values()} & set(checker.results)
        await checker.prepare(self.entry.id)
        assert tried <= set(checker.cases)  # new cases come last, so the old IDs stay
        return f"Placed. New cases over all tests: {len(new)}. List the cases again."

    async def _check_cases(self, asked: tools.CheckCases) -> str:
        checker = self._checker
        if unknown := [name for name in asked.cases if name not in checker.case_ids]:
            raise ToolFault(f"not in this test's list of cases: {', '.join(unknown)[:200]}")
        if asked.quote and asked.quote not in self._run.documents:
            raise ToolFault("the quote must be exact words from the project's documents")
        hints = Hints(query=asked.query, body=asked.body, value=asked.value, quote=asked.quote)
        lines: list[str] = []
        for name in dict.fromkeys(asked.cases):
            result = checker.results.get(name)
            if not result or result.verdict != "flaw":  # a proven flaw isn't tried again
                result = await checker.carry_out(name, hints)
                self._keep(result)
            lines.append(f"{name}: {result.verdict.replace('_', ' ')}. {result.reason}")
            if self.over:
                break
        return "\n".join(lines)

    async def repeat(self, recipe: ProofRecipe) -> CheckResult | str:
        """Carry out one known case again, without a model. A text says why there is none."""
        checker = self._checker
        if recipe.seen and isinstance(checker, SqlChecker):
            seen = recipe.seen
            checker.observe(seen.method, seen.path, seen.query, seen.headers)
        await checker.sections(self.entry.id)
        if name := checker.find(recipe):
            return await checker.carry_out(name, recipe.hints)
        for result in checker.results.values():
            if result.verdict == "skipped" and result.what == recipe.case:
                return result if result.rules_out else f"it can't be tested now: {result.reason}"
        return "the product's documents no longer have this case"

    @property
    def stopped_by_rule(self) -> bool:
        """Did the gateway hold or block a request of this test?"""
        return self._stopped_by_rule

    def exchange(self, evidence_id: str) -> tuple[str, str, SafeResponse]:
        """What was asked, the body that was sent, and the reply."""
        reply = self._replies[evidence_id]
        return reply.request, reply.body, reply.response

    def _keep(self, result: CheckResult) -> None:
        run, ledger = self._run.job.run_id, self._run.ledger
        shown = result.model_copy(update={"reason": str(self._run.trace.clean(result.reason))})
        ledger.add_check(run, self.entry.id, result.case_id, shown.model_dump_json())
        self._run.trace.add("case", self.entry.id, result=shown.model_dump())
        if result.verdict == "flaw":
            ledger.add_candidate(run, CandidateFinding(
                entry_id=result.entry_id, endpoint=result.endpoint, accounts=result.accounts,
                claim=shown.reason, evidence_ids=result.evidence_ids,
                control_evidence_ids=result.control_evidence_ids, proven=result.proven,
                design_risk=result.design_risk, recipe=result.recipe,
            ))  # fmt: skip

    def _finish_checks(self, asked: tools.FinishTest) -> bool:
        """Can a test with these cases end like this? Return True if that settles it."""
        checker = self._checker
        if asked.status not in ("completed", "not_applicable"):
            return False
        if not checker.case_ids:
            if asked.status == "completed":
                raise ToolFault("list the cases first. If there are none, say why it can't apply")
            return False
        if asked.status == "not_applicable":
            raise ToolFault(f"code found {len(checker.case_ids)} cases, so this test does apply")
        if waiting := [name for name in checker.case_ids if name not in checker.results]:
            raise ToolFault(f"these cases haven't been tried: {', '.join(waiting)}")
        results = [checker.results[name] for name in checker.case_ids]
        if not any(result.verdict in ("flaw", "no_flaw") for result in results):
            self._end("failed", f"no case gave a clear answer: {results[0].reason}")
            return True
        return False

    async def _ask(self, request: dict[str, Any]) -> GatewayResult:
        """Wait if the gateway says it's too fast, or if a person has to approve the request."""
        waited, tries = 0.0, 0
        while True:
            try:
                result = await self._run.job.ask(request)
            except Exception as error:
                self._end("failed", "the safety gateway didn't answer", ends_run=True)
                raise ToolFault("the safety gateway didn't answer") from error
            if result.response:  # a redirect was sent already, and asking again would repeat it
                return result
            if result.rule == "rate" and tries < RATE_TRIES:
                tries += 1
                await self._run.pause(RATE_PAUSE)
            elif result.decision == "held" and waited < APPROVAL_SECONDS:
                await self._run.pause(APPROVAL_PAUSE if waited else 0)
                waited += APPROVAL_PAUSE
            else:
                return result

    def _reply(self, evidence_id: str) -> _Reply:
        if evidence_id not in self._replies:
            raise ToolFault(f"{evidence_id} isn't a reply from this test")
        return self._replies[evidence_id]

    def _show(self, evidence_id: str, start: int = 0) -> str:
        reply = self._reply(evidence_id)
        response, length = reply.response, len(reply.response.body)
        size = f"characters {start} to {min(start + MOST_BODY, length)} of {length}"
        cut = ", and the gateway cut off the rest" if response.truncated else ""
        return (
            f"Evidence {evidence_id}: {reply.request}\nStatus {response.status} after "
            f"{response.seconds} seconds. Body: {size}{cut}\n"
            f"{prompts.untrusted(_text(response, start, MOST_BODY))}"
        )

    async def _read_evidence(self, asked: tools.ReadEvidence) -> str:
        return self._show(asked.evidence_id, asked.start)

    async def _compare_replies(self, asked: tools.CompareReplies) -> str:
        pair = [self._reply(name).response for name in (asked.first, asked.second)]
        lines = [
            f"Status: {pair[0].status} and {pair[1].status}",
            f"Bodies: {'the same' if pair[0].body == pair[1].body else 'different'}, "
            f"{len(pair[0].body)} and {len(pair[1].body)} characters",
            f"Seconds: {pair[0].seconds} and {pair[1].seconds}",
        ]
        if asked.marker:
            has = ["yes" if asked.marker in response.body else "no" for response in pair]
            lines.append(f"Has the marker: {has[0]} and {has[1]}")
        return "\n".join(lines)

    # The code. These tools are only offered with Option 2, and they fail without it

    async def _from_code(self, look: Callable[[CodeReader], str]) -> str:
        code = self._run.job.code
        if not code:
            raise ToolFault("the owner hasn't approved reading the code")
        try:
            return await asyncio.to_thread(look, code)
        except CodeRefused as error:
            raise ToolFault(str(error)) from None

    async def _code_list(self, asked: tools.CodeList) -> str:
        return prompts.untrusted(await self._from_code(lambda code: code.listing(asked.path)))

    async def _code_search(self, asked: tools.CodeSearch) -> str:
        found = await self._from_code(lambda code: code.search(asked.text, asked.path))
        return prompts.untrusted(found)

    async def _code_read(self, asked: tools.CodeRead) -> str:
        text = await self._from_code(lambda code: code.read(asked.path, asked.start, asked.end))
        return prompts.untrusted(text)

    async def _report_lead(self, asked: tools.ReportLead) -> str:
        return await self._from_code(lambda code: code.report(
            self.entry.id, asked.path, asked.line, asked.reason, asked.endpoint
        ))  # fmt: skip

    async def _report_finding(self, asked: tools.ReportFinding) -> str:
        for evidence_id in (*asked.evidence_ids, *asked.control_evidence_ids):
            self._reply(evidence_id)
        clean = self._run.trace.clean
        texts = {"endpoint": clean(asked.endpoint), "claim": clean(asked.claim)}
        candidate = CandidateFinding(entry_id=self.entry.id, **(asked.model_dump() | texts))
        self._run.ledger.add_candidate(self._run.job.run_id, candidate)
        return "Recorded. Now finish the test, or report another endpoint."

    async def _finish_test(self, asked: tools.FinishTest) -> str:
        """The AI proposes an ending, and code checks that it can be true."""
        for item in asked.evidence:
            if item not in self._replies and (len(item) < 8 or item not in self._run.documents):
                raise ToolFault(f"this isn't a reply from this test or an exact quote: {item[:80]}")
        if asked.status == "not_applicable" and not asked.evidence:
            raise ToolFault("say why with evidence IDs or exact quotes from the documents")
        if asked.status == "blocked" and not self._stopped_by_rule:
            raise ToolFault("nothing was blocked in this test")
        if not self._finish_checks(asked):
            self._end(asked.status, asked.reason, asked.evidence)
        return "The test is over."
