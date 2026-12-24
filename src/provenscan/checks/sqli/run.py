"""Carry out database tests. Code fills in approved templates, sends them and judges the replies."""

from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, replace
from typing import Any, Literal
from urllib.parse import quote

from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.compare import AccessVerdict as Judged
from provenscan.checks.rbac.compare import answered, data, pairs
from provenscan.checks.rbac.table import Access, Account
from provenscan.checks.shared import (
    CheckResult,
    Hints,
    Leftovers,
    Notes,
    Send,
    Worker,
    new_mark,
)
from provenscan.checks.sqli.inputs import (
    InputField,
    LoginForm,
    login_forms,
    observe,
    read_inputs,
    with_sample,
)
from provenscan.checks.sqli.judge import (
    ROUNDS,
    ErrorRound,
    PairRounds,
    Shape,
    TimedResult,
    changing,
    follows,
    judge_boolean,
    judge_error,
    judge_timing,
    judged,
    shape,
    unstable,
)
from provenscan.checks.sqli.templates import (
    MOST_COLUMNS,
    TemplateError,
    TemplateSet,
    cells,
    is_sample,
    nulls,
)
from provenscan.core.recipe import ProofRecipe, SeenInput
from provenscan.core.tools import NotSent, ToolFault
from provenscan.gateway.models import SafeResponse, SignInAttempt

TEXT_TESTS = ("SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04")
# One flaw often shows in several ways. It's reported once, under the most direct one: an error on
# the page, then a row on the page, then a yes or no, and only then a delay.
_DIRECT = ("SQLI-01", "SQLI-04", "SQLI-02", "SQLI-03")
_NEXT_ID = 1_000_000
_Opened = Literal["none", "its own", "another"]


@dataclass(frozen=True)
class SqlCase:
    id: str
    entry: str
    target: InputField | LoginForm
    person: Account | None = None
    """Whose sign-in is tried, or whose own text is changed."""
    helper: Account | None = None
    """A second spare account, whose stored text the test looks for."""

    @property
    def endpoint(self) -> str:
        return self.target.route.endpoint

    def __str__(self) -> str:
        if isinstance(self.target, LoginForm):
            who = self.person.alias if self.person else "nobody"
            return f"{self.endpoint} {self.target.name}, as {who} (a person must approve)"
        note = " (changes data, so a person must approve)" if self.entry == "SQLI-07" else ""
        return f"{self.target}{note}"


@dataclass(frozen=True)
class _Found:
    """A verdict with the replies behind it."""

    entry: str
    judged: Judged
    notes: Notes
    endpoint: str = ""


class SqlChecker(Worker):
    def __init__(
        self, access: Access, routes: list[Route], document: dict[str, Any],
        templates: TemplateSet, send: Send, leftovers: Leftovers,
    ) -> None:  # fmt: skip
        super().__init__(access, routes, send, leftovers)
        self.templates = templates
        self.inputs = read_inputs(document, routes, access)
        self.cases: dict[str, SqlCase] = {}
        self._who: dict[tuple[str, str], Account] = {}
        self._trouble = False

    # Choosing

    @property
    def case_ids(self) -> list[str]:
        return list(self.cases)

    def endpoint(self, case_id: str) -> str:
        return self.cases[case_id].endpoint

    def observe(
        self, method: str, path: str, query: Mapping[str, str], headers: Mapping[str, str]
    ) -> None:
        self.inputs += observe(self.inputs, self.routes, method, path, query, headers)

    async def sections(self, entry: str) -> dict[str, Sequence[object]]:
        targets, skipped = self._targets(entry)
        have = {(one.endpoint, str(one.target)) for one in self.cases.values()}
        for case in targets:
            if (case.endpoint, str(case.target)) not in have:
                name = f"{entry}.{len(self.cases) + 1}"
                self.cases[name] = replace(case, id=name)
        for what, why in skipped.items():
            name = f"{entry} skipped {what}"
            self.results[name] = CheckResult(
                case_id=name, entry_id=entry, what=what, accounts=(), verdict="skipped",
                endpoint=" ".join(what.split(" ")[:2]), reason=why,
            )  # fmt: skip
        return {
            "Cases of this test": [f"{case.id}: {case}" for case in self.cases.values()],
            "Inputs that this test skips": [f"{what}: {why}" for what, why in skipped.items()],
        }

    def _targets(self, entry: str) -> tuple[list[SqlCase], dict[str, str]]:
        if entry == "SQLI-05":
            return self._logins()
        if entry == "SQLI-07":
            return self._stored()
        kinds = ("text",) if entry in TEXT_TESTS else ("sort", "number", "shape")
        chosen = [one for one in self.inputs if one.kind in kinds]
        # A body field belongs to the text tests, and it's listed there even if it can't be tested.
        if entry in TEXT_TESTS:
            chosen += [one for one in self.inputs if one.kind == "stored"]
        cases = [SqlCase("", entry, one) for one in chosen if not one.why_not]
        return cases, {str(one): one.why_not for one in chosen if one.why_not}

    def _spares(self) -> list[Account]:
        return [account for account in self.access.accounts if account.spare]

    def _logins(self) -> tuple[list[SqlCase], dict[str, str]]:
        forms, spares = login_forms(self.routes), self._spares()
        if not spares:
            why = "this needs a spare test account"
            return [], {f"{form.route.endpoint} {form.name}": why for form in forms}
        return [SqlCase("", "SQLI-05", form, spares[0]) for form in forms], {}

    def _stored(self) -> tuple[list[SqlCase], dict[str, str]]:
        cases: list[SqlCase] = []
        skipped: dict[str, str] = {}
        for one in (field for field in self.inputs if field.kind == "stored"):
            route = one.route
            if route.method not in ("PUT", "PATCH") or route.params or one.type != "string":
                skipped[str(one)] = "code can't save this and put it back safely"
                continue
            may = [
                account
                for account in self._spares()
                if self.access.decide(account.role, route.action, route.resource).allow
                and self.access.decide(account.role, route.action, route.resource).scope == "own"
            ]
            if len(may) < 2:
                skipped[str(one)] = "this needs two spare accounts that may change it"
                continue
            cases.append(SqlCase("", "SQLI-07", one, may[0], may[1]))
        return cases, skipped

    # Running

    async def carry_out(self, case_id: str, hints: Hints) -> CheckResult:
        case = self.cases[case_id]
        if hints.value and not is_sample(hints.value):
            raise ToolFault("the value must be a plain word, number or name. Code adds the rest")
        self._notes = Notes()
        found = _Found(case.entry, judged("inconclusive", "it wasn't tried"), self._notes)
        blocked = False
        try:
            if isinstance(case.target, LoginForm):
                found = await self._login(case, case.target)
            elif case.entry == "SQLI-07":
                found = await self._second_order(case, case.target)
            elif case.entry in TEXT_TESTS:
                found = await self._most_direct(case.entry, with_sample(case.target, hints.value))
            else:
                found = await self._shaped(with_sample(case.target, hints.value))
        except (ToolFault, TemplateError) as fault:
            blocked = isinstance(fault, NotSent)
            reason = str(fault).partition("\nThe reply before")[0]
            found = _Found(case.entry, judged("inconclusive", reason), self._notes)
        observed = isinstance(case.target, InputField) and case.target.observed
        seen = _as_seen(case.target) if isinstance(case.target, InputField) and observed else None
        result = CheckResult(
            case_id=case.id, entry_id=found.entry, what=str(case),
            endpoint=found.endpoint or case.endpoint,
            accounts=tuple(a.alias for a in (case.person, case.helper) if a),
            verdict="blocked" if blocked else found.judged.verdict, reason=found.judged.reason,
            evidence_ids=tuple(found.notes.proof),
            control_evidence_ids=tuple(found.notes.control),
            # An address that only the AI has named isn't in the owner's documents.
            proven=found.judged.verdict == "flaw" and not (
                observed and case.target.route not in self.routes
            ),
            recipe=ProofRecipe(
                test=case.entry, finds=found.entry, endpoint=case.endpoint, case=str(case),
                hints=hints, seen=seen,
            ),
        )  # fmt: skip
        self.results[case.id] = result
        return result

    def find(self, recipe: ProofRecipe) -> str | None:
        return next((name for name, case in self.cases.items() if str(case) == recipe.case), None)

    # Sending

    async def _put(
        self, field: InputField, value: str, account: Account, *, proof: bool = False
    ) -> SafeResponse:
        """Send one value in one input. Only an ordinary one or a filled template can leave here."""
        if not is_sample(value) and not self.templates.which(value):
            raise ToolFault("this isn't an approved test value")
        path, query, headers = self._place(field, value)
        sent = await self._ask(
            field.route.method, path, account, query=query, headers=headers, proof=proof
        )
        failed = sent.response.status >= 500
        if failed and not self._trouble:
            # Broken commands can look like a struggling product. So ask ordinary things in
            # between, which also shows that it still works.
            self._trouble = True
            try:
                for _ in range(2):
                    await self._put(field, self._sample(field), account)
            finally:
                self._trouble = False
        return sent.response

    def _place(self, field: InputField, value: str) -> tuple[str, dict[str, str], dict[str, str]]:
        path = field.route.path
        others = [one for one in self.inputs if one.route is field.route and one.name != field.name]
        for name in field.route.params:
            here = value if (field.location, field.name) == ("path", name) else next(
                (one.sample for one in others if one.name == name), "1"
            )  # fmt: skip
            path = path.replace("{" + name + "}", quote(here, safe=""))
        needed = {one.name: self._sample(one) for one in others
                  if one.location == "query" and one.name in field.route.query}  # fmt: skip
        query = needed | ({field.name: value} if field.location == "query" else {})
        return path, query, {field.name: value} if field.location == "header" else {}

    @staticmethod
    def _sample(field: InputField) -> str:
        fallback = "a" if field.type == "string" and field.kind == "text" else "1"
        return field.sample if is_sample(field.sample) else fallback

    async def _account(self, field: InputField) -> Account:
        """The account that sees the most here. One for each role is tried."""
        key = (field.route.endpoint, self._sample(field))
        if key in self._who:
            return self._who[key]
        ordinary = [a for a in self.access.accounts if not a.spare] or list(self.access.accounts)
        people = {account.role: account for account in reversed(ordinary)}
        best: tuple[int, Account] | None = None
        for account in people.values():
            reply = await self._put(field, self._sample(field), account)
            if answered(reply) and (best is None or len(reply.body) > best[0]):
                best = (len(reply.body), account)
        if best is None:
            raise ToolFault("no account gets an ordinary reply here. Another value may help")
        self._who[key] = best[1]
        return best[1]

    # One flaw, one finding

    async def _try(self, entry: str, field: InputField) -> _Found:
        self._notes = Notes()
        technique: Callable[..., Any] = {
            "SQLI-01": self._error, "SQLI-02": self._boolean,
            "SQLI-03": self._timing, "SQLI-04": self._union,
        }[entry]  # fmt: skip
        verdict: Judged = await technique(field, await self._account(field))
        return _Found(entry, verdict, self._notes)

    async def _most_direct(self, entry: str, field: InputField) -> _Found:
        found = await self._try(entry, field)
        if found.judged.verdict != "flaw":
            return found
        for better in _DIRECT[: _DIRECT.index(entry)]:
            direct = await self._try(better, field)
            if direct.judged.verdict == "flaw":
                reason = f"{direct.judged.reason}. Reported as {better}, which shows it directly"
                return replace(direct, judged=judged("flaw", reason))
        return found

    async def _error(self, field: InputField, account: Account) -> Judged:
        sample, rounds = self._sample(field), list[ErrorRound]()
        for _ in range(2):
            normal = await self._put(field, sample, account)
            broken = self.templates.build("quote-open", sample=sample)
            doubled = self.templates.build("quote-doubled", sample=sample)
            rounds.append(ErrorRound(
                normal, await self._put(field, broken, account, proof=True),
                await self._put(field, doubled, account),
            ))  # fmt: skip
        return judge_error(rounds)

    async def _boolean(self, field: InputField, account: Account) -> Judged:
        """First with a value that may find something, then with an added empty row."""
        sample = self._sample(field)
        look = await self._looker(field, account)
        parts = {"sample": sample}
        if await look("and-true", parts) != await look("and-false", parts):
            return await self._pairs(look, "and", parts)
        ordinary = await look("row-escaped", {"sample": sample, "nulls": nulls(1)})
        for count in range(1, MOST_COLUMNS + 1):
            parts = {"sample": sample, "nulls": nulls(count)}
            true = await look("row-true", parts)
            if true != ordinary and true != await look("row-false", parts):
                return await self._pairs(look, "row", parts)
        return judged("no_flaw", "true and false conditions give the same reply")

    async def _looker(self, field: InputField, account: Account, instead: str = "\0") -> Any:  # noqa: ANN401
        """Send a template and return what the reply says, without what always changes."""
        first = await self._put(field, self._sample(field), account)
        ignore = changing(first, await self._put(field, self._sample(field), account))

        async def look(name: str, parts: Mapping[str, str], *, proof: bool = False) -> Shape:
            value = self.templates.build(name, **parts)
            reply = await self._put(field, value, account, proof=proof)
            return shape(reply, [value], ignore, instead)

        return look

    async def _pairs(
        self, look: Any, family: str, parts: Mapping[str, str], what: str = "reply"  # noqa: ANN401
    ) -> Judged:  # fmt: skip
        true, false = list[Shape](), list[Shape]()
        for condition in ROUNDS:
            name = f"{family}-{'true' if condition else 'false'}"
            (true if condition else false).append(await look(name, parts, proof=True))
        another = await look(f"{family}-true-again", parts)
        escaped = await look(f"{family}-escaped", parts)
        return judge_boolean(PairRounds(tuple(true), tuple(false), another, escaped), what)

    async def _timing(self, field: InputField, account: Account) -> Judged:
        """Few waits are allowed for each address, so stop at the first one that isn't followed."""
        sample = self._sample(field)
        normal = [(await self._put(field, sample, account)).seconds for _ in range(4)]
        if unstable(normal):
            return judge_timing(normal, [])
        probes: list[TimedResult] = []
        for asked in (0, 1, 2, 1, 0):
            value = self.templates.build("pause", sample=sample, seconds=asked)
            reply = await self._put(field, value, account, proof=True)
            probes.append(TimedResult(asked, reply.seconds))
            if asked and not follows(normal, probes[-1]):
                break
            normal.append((await self._put(field, sample, account)).seconds)
        return judge_timing(normal, probes)

    async def _union(self, field: InputField, account: Account) -> Judged:
        look = await self._looker(field, account)
        sample = self._sample(field)
        ordinary = await look("row-false", {"sample": sample, "nulls": nulls(1)})
        for count in range(1, MOST_COLUMNS + 1):
            parts = {"sample": sample, "nulls": nulls(count)}
            row = await look("row-true", parts)
            if row == ordinary or not 200 <= int(str(row[0])) < 300:
                continue
            if row == await look("row-false", parts):
                continue
            for place in range(count):
                shown = [await self._marked(field, account, count, place) for _ in range(2)]
                if not all(shown):
                    continue
                mark = new_mark()
                if _holds(await self._put(field, mark, account), mark):
                    return judged("no_flaw", "the product repeats any text that is sent to it")
                return judged("flaw", "a row that holds only our own marker appears in the results")
            return judged("no_flaw", "an added row changes the reply, but its text isn't shown")
        return judged("no_flaw", "no added row appears in the results")

    async def _marked(self, field: InputField, account: Account, count: int, place: int) -> bool:
        mark = new_mark()
        value = self.templates.build(
            "row-marker", sample=self._sample(field), cells=cells(count, place, mark)
        )
        return _holds(await self._put(field, value, account, proof=True), mark)

    # Fields that aren't written between quotes

    async def _shaped(self, field: InputField) -> _Found:
        account = await self._account(field)
        self._notes = Notes()
        if field.kind == "sort":
            verdict = await self._sort(field, account)
        else:
            verdict = await self._sum(field, account)
            if verdict.verdict != "flaw" and field.type == "string":
                verdict = await self._boolean(field, account)
        return _Found("SQLI-06", verdict, self._notes)

    async def _sort(self, field: InputField, account: Account) -> Judged:
        column = field.sample if field.sample.isidentifier() else "id"
        field = replace(field, sample=column)
        look = await self._looker(field, account, column)
        ignore = changing(*[await self._put(field, column, account) for _ in range(2)])
        usual = shape(await self._put(field, column, account), ignore=ignore)
        parts = {"column": column}
        if await look("sort-true", parts) == await look("sort-false", parts):
            return judged("no_flaw", "the order doesn't follow an expression")
        true, false = list[Shape](), list[Shape]()
        for condition in ROUNDS:
            name = "sort-true" if condition else "sort-false"
            (true if condition else false).append(await look(name, parts, proof=True))
        another = await look("sort-true-again", parts)
        unknown = shape(await self._put(field, new_mark(), account), ignore=ignore)
        if true[0] != usual or unknown in false:
            return judged("no_flaw", "the order changes, but not the way the expression says")
        return judge_boolean(PairRounds(tuple(true), tuple(false), another), "order")

    async def _sum(self, field: InputField, account: Account) -> Judged:
        """Does 3-1 act like 2, and 4-1 like 3?"""
        start = self._sample(field)
        if not start.isdigit():
            return judged("no_flaw", "its ordinary value isn't a number")
        number = int(start)
        base = await self._put(field, start, account)
        ignore = changing(base, await self._put(field, start, account))

        async def plain(result: int) -> Shape:
            return shape(await self._put(field, str(result), account), ignore=ignore)

        async def total(result: int, *, proof: bool = False) -> Shape:
            value = self.templates.build("sum", number=result + 1)
            reply = await self._put(field, value, account, proof=proof)
            return shape(reply, [value], ignore, str(result))

        usual = shape(base, ignore=ignore)
        other = next((n for n in (number + 1, _NEXT_ID) if n != number), number)
        different = await plain(other)
        if different == usual:
            other, different = _NEXT_ID, await plain(_NEXT_ID)
        if different == usual:
            return judged("inconclusive", "the reply is the same for any number")
        if await total(number) != usual:
            return judged("no_flaw", "a small sum isn't worked out")
        true = [await total(number, proof=True) for _ in range(3)]
        false = [await total(other, proof=True) for _ in range(3)]
        if set(true) == {usual} and set(false) == {different}:
            return judged("flaw", f"sums are worked out: {number + 1}-1 acts like {number}")
        return judged("no_flaw", "only one of two sums acts like its result")

    # Signing in

    async def _login(self, case: SqlCase, form: LoginForm) -> _Found:
        """Only one named account can match, and the gateway keeps the sessions."""
        person = case.person
        assert person
        page = next(iter(self.own_pages(person)), None)
        if not page:
            raise ToolFault(f"no page shows whose session it is for {person.alias}")
        mine = await self._ask("GET", page.path, person)
        ignore = changing(mine.response, (await self._ask("GET", page.path, person)).response)

        async def attempt(password: str, ending: str = "", *, proof: bool = False) -> _Opened:
            """Whose session did it open?"""
            left = f"{person.alias}: a session from {form.route.endpoint} may still be open"
            self._left.add(left)
            trying = SignInAttempt.model_validate({
                "account": person.alias, "password": password, "ending": ending,
                "username_field": form.name, "password_field": form.password,
            })  # fmt: skip
            try:
                sent = await self._ask("POST", form.route.path, None, attempt=trying, proof=proof)
            except NotSent:
                self._left.clear(left)
                raise
            if not sent.session:
                self._left.clear(left)
                return "none"
            try:
                seen = await self._ask("GET", page.path, None, session=sent.session, proof=proof)
            finally:
                if await self.sign_out(sent.session):
                    self._left.clear(left)
            same = shape(seen.response, ignore=ignore) == shape(mine.response, ignore=ignore)
            return "its own" if same else "another"

        if await attempt("right") != "its own":
            verdict = judged("inconclusive", f"{person.alias} can't sign in here at all")
            return _Found("SQLI-05", verdict, self._notes)
        if await attempt("wrong") != "none":
            verdict = judged("inconclusive", "any password works here, which is another problem")
            return _Found("SQLI-05", verdict, self._notes)
        ending = self.templates.build("sign-in-end")
        worked = [await attempt("wrong", ending, proof=True)]
        if worked[0] == "its own":
            worked.append(await attempt("wrong", ending, proof=True))
        if worked == ["its own"] * 2:
            reason = f"signed in as {person.alias} with a wrong password"
            return _Found("SQLI-05", judged("flaw", reason), self._notes)
        verdict = judged("inconclusive", "it worked once, but not when it was repeated")
        if worked[0] == "none":
            verdict = judged("no_flaw", "text that ends the command early is refused")
        elif worked[0] == "another":
            reason = f"it opened a session, but not {person.alias}'s. A person should look at this"
            verdict = judged("inconclusive", reason)
        return _Found("SQLI-05", verdict, self._notes)

    # Text that is saved now and used later

    async def _second_order(self, case: SqlCase, field: InputField) -> _Found:
        """The helper saves a marker. Then the other account saves that marker with a condition.

        A later page finds the helper's marker only if the database works out the condition."""
        person, helper = case.person, case.helper
        assert person and helper
        mark = new_mark()
        async with AsyncExitStack() as stack:
            await stack.enter_async_context(self._saved(field, helper, mark))
            save = await stack.enter_async_context(self._saving(field, person))
            pages = await self._later_pages(field, person)
            await save(new_mark())
            plain = {p.path: await self._see(p, person) for p in pages}
            ignore = {p.path: changing(plain[p.path], await self._see(p, person)) for p in pages}

            async def look(name: str, where: list[Route], *, proof: bool = False) -> list[Shape]:
                value = self.templates.build(name, sample=mark)
                if not await save(value, proof=proof):
                    raise ToolFault(f"{field.name} isn't saved the way it was written")
                return [
                    shape(await self._see(p, person, proof=proof), [value, mark], ignore[p.path])
                    for p in where
                ]

            true, false = await look("and-true", pages), await look("and-false", pages)
            again = await look("and-true-again", pages)
            suspects = [
                page
                for page, *replies in zip(pages, true, false, again, strict=True)
                if replies[0] != replies[1] and replies[0] == replies[2]
            ]
            if not suspects:
                reason = "no later page changes with a saved condition"
                return _Found("SQLI-07", judged("no_flaw", reason), self._notes)
            page = suspects[:1]
            self._notes = Notes()
            answers: dict[bool, list[Shape]] = {True: [], False: []}
            for condition in ROUNDS:
                name = "and-true" if condition else "and-false"
                answers[condition] += await look(name, page, proof=True)
            [another] = await look("and-true-again", page)
            rounds = PairRounds(tuple(answers[True]), tuple(answers[False]), another)
            verdict = judge_boolean(rounds, "later page")
        return _Found("SQLI-07", verdict, self._notes, page[0].endpoint)

    async def _later_pages(self, field: InputField, person: Account) -> list[Route]:
        found: list[Route] = []
        for route in self.routes:
            if route.method == "GET" and not route.params and not route.query:
                if route.resource and self.access.decide(
                    person.role, "read", route.resource
                ).allow is False:  # fmt: skip
                    continue
                if answered(await self._see(route, person)):
                    found.append(route)
        return found

    async def _see(self, page: Route, person: Account, *, proof: bool = False) -> SafeResponse:
        return (await self._ask("GET", page.path, person, proof=proof)).response

    @asynccontextmanager
    async def _saved(self, field: InputField, account: Account, value: str) -> AsyncGenerator[None]:
        async with self._saving(field, account) as save:
            if not await save(value):
                raise ToolFault(f"{account.alias} can't save {field.name}")
            yield

    @asynccontextmanager
    async def _saving(self, field: InputField, account: Account) -> AsyncGenerator[Any]:
        """Hand over a function that saves a text and says whether it was kept as written."""
        _, before = await self._profile(account)
        if not isinstance(before.get(field.name), str):
            raise ToolFault(f"no page shows {account.alias} its own {field.name}")
        whole = {n: before[n] for n in field.route.body if n in before}
        others = whole if field.route.method == "PUT" else {}

        async def put(value: str, *, proof: bool = False) -> bool:
            body = others | {field.name: value}
            await self._ask(field.route.method, field.route.path, account, body=body, proof=proof)
            _, now = await self._profile(account, proof=proof)
            return now.get(field.name) == value

        async def save(value: str, *, proof: bool = False) -> bool:
            if not is_sample(value) and not self.templates.which(value):
                raise ToolFault("this isn't an approved test value")
            return await put(value, proof=proof)

        async def undo() -> bool:
            _, now = await self._profile(account)
            return now.get(field.name) == before[field.name] or await put(before[field.name])

        async with self._undo(f"{account.alias}: its {field.name} may have changed", undo):
            yield save


def _as_seen(field: InputField) -> SeenInput:
    value = {field.name: field.sample}
    query, headers = (value, {}) if field.location == "query" else ({}, value)
    return SeenInput(method=field.route.method, path=field.route.path, query=query, headers=headers)


def _holds(reply: SafeResponse, mark: str) -> bool:
    """A value that is exactly the marker. Inside a longer text, it may only be our own request."""
    if not answered(reply):
        return False
    if data(reply) is not None:
        return any(value == mark for _, value in pairs(data(reply)))
    return mark in reply.body and "UNION" not in reply.body
