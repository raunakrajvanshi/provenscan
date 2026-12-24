"""Carry out login-token tests. The gateway changes the tokens, and code here judges the replies.

Every page is checked first: does the token open it, and is one with a random signature refused?
What those requests show is kept for the whole run, so that all eight tests can use it."""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from provenscan.checks.jwt import keys
from provenscan.checks.rbac.api import Route
from provenscan.checks.rbac.compare import AccessVerdict as Judged
from provenscan.checks.rbac.compare import answered
from provenscan.checks.rbac.table import Access, Account
from provenscan.checks.shared import CheckResult, Hints, Leftovers, Notes, Send, Worker
from provenscan.checks.sqli.judge import changing, judged, shape
from provenscan.core.recipe import ProofRecipe
from provenscan.core.tools import NotSent, ToolFault
from provenscan.gateway.models import Forge, SafeResponse, TokenInfo

SPELLINGS = ("none", "None", "NONE", "nOnE")
JWKS = "/.well-known/jwks.json"
# If the signature isn't checked at all, these prove nothing of their own.
_NEED_A_CHECK = ("JWT-01", "JWT-02", "JWT-04", "JWT-05")
_NOT_NEW = ("refresh", "revoke", "logout", "signout", "introspect", "verify", "reset", "csrf")
# In seconds: the longest wait for a token to expire, what a token must still have left, and how
# long a sign-out may take to have effect.
LONGEST_WAIT, LEFT, SETTLE = 240, 2, 5
MOST_PARTNERS = 4


@dataclass(frozen=True)
class Login:
    """A genuine token, by its harmless name. The gateway has the token itself."""

    account: Account
    source: Route | None
    """The request that gave it, or None if it came from signing in."""
    session: str
    about: TokenInfo | None
    """None if it isn't a JSON Web Token."""
    arrived: float
    took: float = 0

    @property
    def kind(self) -> tuple[str, str]:
        return self.account.alias, self.source.endpoint if self.source else ""

    @property
    def lasts(self) -> float | None:
        return self.about.lasts if self.about else None

    def left(self, now: float) -> float:
        """Seconds that it surely still has. Whole seconds in a token can cost up to one."""
        if self.lasts is None:
            return float("inf")
        return self.arrived - self.took + self.lasts - 1 - now

    def __str__(self) -> str:
        what = f"a token from {self.source.endpoint}" if self.source else "a sign-in token"
        return f"{what} for {self.account.alias}"


@dataclass
class Page:
    """A page that needs a token, with the replies that everything else is compared with."""

    route: Route
    login: Login
    usual: SafeResponse
    ignore: frozenset[str]
    evidence: list[str]
    checked: bool = True
    """Is a random signature refused?"""
    refused: SafeResponse | None = None
    """What comes for text that isn't a token. Some products answer that politely, with a 200."""
    unsigned: "_Found | None" = None

    def shows(self, reply: SafeResponse, like: SafeResponse | None = None) -> bool:
        like = like or self.usual
        return answered(reply) and shape(reply, ignore=self.ignore) == shape(
            like, ignore=self.ignore
        )


@dataclass(frozen=True)
class _Found:
    """A verdict with the replies behind it."""

    entry: str
    judged: Judged
    notes: Notes
    accounts: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Ended:
    """A login that opened a page and was then ended, by waiting or by signing out."""

    login: Login | None
    evidence: tuple[str, ...]
    trouble: str = ""


@dataclass
class Known:
    """What all token tests of one run share."""

    logins: dict[tuple[str, str], Login] = field(default_factory=dict[tuple[str, str], Login])
    pages: dict[str, Page] = field(default_factory=dict[str, Page])
    closed: dict[str, str] = field(default_factory=dict[str, str])
    """Pages that can't show anything about tokens, and why."""


@dataclass(frozen=True)
class JwtCase:
    id: str
    entry: str
    page: Page

    def __str__(self) -> str:
        return f"{self.page.route.endpoint} with {self.page.login}"


class JwtChecker(Worker):
    def __init__(
        self, access: Access, routes: list[Route], document: dict[str, Any], send: Send,
        leftovers: Leftovers, *, pause: Callable[[float], Awaitable[None]],
        clock: Callable[[], float], known: Known, weak_list: str = "",
    ) -> None:  # fmt: skip
        super().__init__(access, routes, send, leftovers)
        self._document, self._pause, self._clock = document, pause, clock
        self._known, self._weak_list = known, weak_list
        self.cases: dict[str, JwtCase] = {}
        self._ended: dict[str, _Ended] = {}
        self._signed_out: set[str] = set()
        self._keys: dict[str, tuple[list[tuple[str, str]], str]] = {}

    @property
    def case_ids(self) -> list[str]:
        return list(self.cases)

    def endpoint(self, case_id: str) -> str:
        return self.cases[case_id].page.route.endpoint

    # Choosing

    async def sections(self, entry: str) -> dict[str, Sequence[object]]:
        skipped = await self._survey()
        have = {case.page.route.endpoint for case in self.cases.values()}
        for name, page in self._known.pages.items():
            if why := await self._why_not(entry, page):
                skipped[name] = why
            elif name not in have:
                case = JwtCase(f"{entry}.{len(self.cases) + 1}", entry, page)
                self.cases[case.id] = case
        for what, why in skipped.items():
            name, page = f"{entry} skipped {what}", self._known.pages.get(what)
            evidence = tuple(page.evidence) if page else ()
            self.results[name] = CheckResult(
                case_id=name, entry_id=entry, what=what, endpoint=what, accounts=(),
                verdict="skipped", reason=why, control_evidence_ids=evidence,
                rules_out=bool(page and _cannot_have(entry, page)),
            )  # fmt: skip
        return {
            "Cases of this test": [f"{case.id}: {case}" for case in self.cases.values()],
            "Pages that this test skips": [f"{what}: {why}" for what, why in skipped.items()],
        }

    async def _why_not(self, entry: str, page: Page) -> str:
        """Why this test can't be done on this page, or an empty string."""
        about = page.login.about
        if entry == "JWT-07":
            if page.login.source:
                return "it uses another kind of token than the one that sign-out ends"
            return "" if self.sign_outs else "the API document shows no way to sign out"
        if not about:
            return "its token isn't a JSON Web Token"
        shared_secret = about.alg.startswith("HS")
        if entry == "JWT-02":
            if shared_secret:
                return f"its token uses {about.alg}, which has no public key"
            return "" if (await self._public_keys(page))[0] else "no public key can be found"
        if entry == "JWT-04" and not shared_secret:
            return f"its token uses {about.alg}, which has no shared secret"
        if entry == "JWT-06":
            if page.login.lasts is None:
                return "its token doesn't say how long it lasts"
            if page.login.lasts + self._leeway > LONGEST_WAIT:
                return f"its token lasts {page.login.lasts / 60:.0f} minutes, too long to wait for"
        if entry == "JWT-08" and not await self._foreign(page):
            return "no test account can get a token for another system"
        return ""

    @property
    def _leeway(self) -> float:
        return self.access.table.clock_difference_seconds

    # The controls, which come before everything else

    async def _survey(self) -> dict[str, str]:
        """Look at every page that can be read without knowing an ID. Return the ones left out."""
        known, trouble = self._known, dict[str, str]()
        for route in self.routes:
            name = route.endpoint
            if route.method != "GET" or name in known.pages:
                continue
            if route.params or route.query:
                trouble[name] = "it needs an ID or a search value"
            elif name not in known.closed:
                self._notes = Notes()
                try:
                    if why := await self._look(route):
                        known.closed[name] = why
                except ToolFault as fault:  # it may work for the next test
                    trouble[name] = _short(fault)
        return known.closed | trouble

    async def _look(self, route: Route) -> str:
        """Which token opens this page, and does the page check it? Say why it's no use, if so."""
        login, usual = await self._opener(route)
        if not usual:
            return "the permission table lets no test account open it"
        if not login:
            return f"no test account can open it: status {usual.status}"
        page = Page(route, login, usual, frozenset(), [])
        again = await self._see(route, login)
        page.ignore = changing(page.usual, again)
        if not page.shows(again):
            return "it changes from one request to the next, so replies can't be compared"
        page.refused = await self._use(page, login, Forge(kind="not-a-token"))
        if page.shows(page.refused):
            return "anyone can open it, so it shows nothing about tokens"
        if login.about:
            accepted = await self._changed(page, Forge(kind="random-signature"))
            if accepted is None:
                return "its reply to a random signature is neither its page nor a refusal"
            page.checked = not accepted
        page.evidence = list(self._notes.control)
        self._known.pages[route.endpoint] = page
        return ""

    async def _opener(self, route: Route) -> tuple[Login | None, SafeResponse | None]:
        """Try each kind of account, then the tokens that the product gives for other uses."""
        reply: SafeResponse | None = None
        readers = self._readers(route)
        for account in readers:
            login = await self._login(account)
            reply = await self._see(route, login)
            if answered(reply):
                return login, reply
            if reply.status == 401:  # it isn't about the account, so another one won't help
                break
        for source in self._sources if readers else []:
            try:
                login = await self._login(readers[0], source)
            except NotSent:
                raise
            except ToolFault:
                continue
            reply = await self._see(route, login)
            if answered(reply):
                return login, reply
        return None, reply

    def _allowed_here(self, route: Route) -> list[Account]:
        """Accounts that the permission table lets open it, or doesn't mention. Spare ones first."""
        ordered = sorted(self.access.accounts, key=lambda account: not account.spare)
        if not route.resource:
            return ordered
        return [
            a for a in ordered
            if self.access.decide(a.role, route.action, route.resource).allow is not False
        ]  # fmt: skip

    def _readers(self, route: Route) -> list[Account]:
        """One account for each role is enough to find out who can open it."""
        found: dict[str, Account] = {}
        for account in self._allowed_here(route):
            found.setdefault(account.role, account)
        return list(found.values())

    @property
    def _sources(self) -> list[Route]:
        """Requests that give a signed-in user a token for another use."""
        found: list[Route] = []
        for route in self.routes:
            last = route.path.rsplit("/", 1)[-1].lower()
            wanted = "token" in last and not any(word in last for word in _NOT_NEW)
            needs = route.params or route.body or route.query
            if route.method == "POST" and wanted and not needs:
                found.append(route)
        return found

    # Logins

    async def _login(self, account: Account, source: Route | None = None) -> Login:
        """A genuine token with some life left. If the last one is nearly over, get a new one."""
        old = self._known.logins.get((account.alias, source.endpoint if source else ""))
        if old and old.left(self._clock()) > LEFT:
            return old
        new = await self._new_login(account, source)
        self._known.logins[new.kind] = new
        return new

    async def _new_login(self, account: Account, source: Route | None = None) -> Login:
        if source:
            base = await self._login(account)
            sent = await self._ask("POST", source.path, None, session=base.session, keep_token=True)
            if not sent.session:
                raise ToolFault(f"{source.endpoint} gave no token: status {sent.response.status}")
        else:
            pages = self.own_pages(account) or [r for r in self.routes if _is_plain(r)]
            if not pages:
                raise ToolFault("the API document has no page to sign in for")
            sent = await self._ask("GET", pages[0].path, account, new_session=True)
        return Login(
            account, source, sent.session, sent.token, self._clock(), sent.response.seconds
        )

    async def _see(self, route: Route, login: Login, *, proof: bool = False) -> SafeResponse:
        """Open a page with an unchanged token."""
        sent = await self._ask("GET", route.path, None, session=login.session, proof=proof)
        return sent.response

    async def _use(
        self, page: Page, login: Login, forge: Forge | None = None, *, proof: bool = False
    ) -> SafeResponse:
        """Send a token that hasn't expired. If it may have on the way, start again."""
        for _ in range(3):
            fresh = await self._login(login.account, login.source)
            sent = await self._ask(
                "GET", page.route.path, None, session=fresh.session, forge=forge, proof=proof
            )
            if answered(sent.response) or fresh.left(self._clock()) > 0:
                return sent.response
        raise ToolFault("its tokens expire faster than they can be tested")

    # Judging

    async def _changed(self, page: Page, forge: Forge, *, proof: bool = False) -> bool | None:
        """Is the changed token accepted? None if the reply is neither the page nor a refusal."""
        return await self._opens(page, await self._use(page, page.login, forge, proof=proof))

    async def _opens(self, page: Page, reply: SafeResponse) -> bool | None:
        if page.shows(reply):
            return True
        if not answered(reply) or (page.refused and page.shows(reply, page.refused)):
            return False
        # Perhaps the page itself has changed since we first saw it.
        now = await self._use(page, page.login)
        if answered(now) and not page.shows(now):
            page.usual = now
            return page.shows(reply) or None
        return None

    async def _first(
        self, ways: Iterable[tuple[str, Callable[[], Awaitable[bool | None]]]], flaw: str
    ) -> Judged | None:
        """Try each way until one works twice. None if every one of them is refused."""
        unclear: list[str] = []
        for name, attempt in ways:
            before = len(self._notes.proof)
            one = await attempt()
            if one and await attempt():
                proof = self._notes.proof
                self._notes.control += proof[:before]
                self._notes.proof = proof[before:]
                return judged("flaw", flaw.format(name))
            if one is not False:
                unclear.append(name)
        self._notes.control += self._notes.proof
        self._notes.proof = []
        if unclear:
            return judged("inconclusive", f"this didn't give a clear reply: {', '.join(unclear)}")
        return None

    # Running

    async def carry_out(self, case_id: str, hints: Hints) -> CheckResult:
        case = self.cases[case_id]
        page, self._notes = case.page, Notes()
        blocked = False
        try:
            if case.entry in _NEED_A_CHECK and not page.checked:
                found = await self._unsigned(page)
            else:
                found = await self._test(case.entry, page)
        except ToolFault as fault:
            blocked = isinstance(fault, NotSent)
            found = _Found(case.entry, judged("inconclusive", _short(fault)), self._notes)
        verdict = found.judged.verdict
        risk = case.entry == "JWT-07" and verdict == "flaw" and bool(hints.quote)
        reason = found.judged.reason
        if risk:
            reason += f'. The documents say so, so a reviewer should rate it: "{hints.quote}"'
        result = CheckResult(
            case_id=case.id, entry_id=found.entry, what=str(case), endpoint=page.route.endpoint,
            accounts=(page.login.account.alias, *found.accounts),
            verdict="blocked" if blocked else verdict, reason=reason,
            evidence_ids=tuple(dict.fromkeys(found.notes.proof)),
            control_evidence_ids=tuple(dict.fromkeys([*page.evidence, *found.notes.control])),
            proven=verdict == "flaw", design_risk=risk,
            recipe=ProofRecipe(
                test=case.entry, finds=found.entry, endpoint=page.route.endpoint,
                case=page.route.endpoint, hints=hints,
            ),
        )  # fmt: skip
        self.results[case.id] = result
        return result

    def find(self, recipe: ProofRecipe) -> str | None:
        """Each page is one case, whatever kind of token it takes by now."""
        return next(
            (name for name, case in self.cases.items() if case.page.route.endpoint == recipe.case),
            None,
        )

    async def _test(self, entry: str, page: Page) -> _Found:
        if entry == "JWT-03":
            return await (self._edited(page) if page.checked else self._unsigned(page))
        test: Callable[[Page], Awaitable[Judged]] = {
            "JWT-01": self._no_signature, "JWT-02": self._public_as_secret,
            "JWT-04": self._weak_secret, "JWT-05": self._own_key, "JWT-06": self._after,
            "JWT-07": self._after, "JWT-08": self._other_system,
        }[entry]  # fmt: skip
        verdict = await test(page)
        return _Found(entry, verdict, self._notes)

    # Forged signatures

    def _way(self, page: Page, forge: Forge) -> Callable[[], Awaitable[bool | None]]:
        return lambda: self._changed(page, forge, proof=True)

    async def _no_signature(self, page: Page) -> Judged:
        ways = [
            (one, self._way(page, Forge(kind="no-signature", spelling=one))) for one in SPELLINGS
        ]
        found = await self._first(ways, "a token without a signature is accepted, with alg: {}")
        return found or judged("no_flaw", "tokens without a signature are refused")

    async def _public_as_secret(self, page: Page) -> Judged:
        texts, evidence = await self._public_keys(page)
        self._notes.control += [evidence] if evidence else []
        ways = [(name, self._way(page, Forge(kind="public-key", key=text))) for name, text in texts]
        found = await self._first(
            ways, "a token signed as HS256 with the public key is accepted. The secret was {}"
        )
        return found or judged("no_flaw", "HS256 tokens signed with the public key are refused")

    async def _public_keys(self, page: Page) -> tuple[list[tuple[str, str]], str]:
        """The texts of the product's public keys, and the reply that showed them."""
        key_id = page.login.about.key_id if page.login.about else ""
        if key_id not in self._keys:
            listed = [r.path for r in self.routes if _is_plain(r) and "jwks" in r.path.lower()]
            found, evidence = keys.from_documents(self._document), ""
            try:
                sent = await self._ask("GET", next(iter(listed), JWKS), None)
            except NotSent:
                pass  # the owner may have put it off limits
            else:
                if answered(sent.response) and (more := keys.from_jwks(sent.response.body, key_id)):
                    found, evidence = [*more, *found], sent.evidence_id
            texts = [form for key in found[: keys.MOST_KEYS] for form in keys.forms(key)]
            self._keys[key_id] = (list(dict.fromkeys(texts)), evidence)
        return self._keys[key_id]

    async def _own_key(self, page: Page) -> Judged:
        if await self._changed(page, Forge(kind="own-key")) is not False:
            return judged("inconclusive", "our own key is accepted even if the header names no key")
        untried = ""

        def through(via: Any) -> Callable[[], Awaitable[bool | None]]:  # noqa: ANN401
            async def attempt() -> bool | None:
                nonlocal untried
                try:
                    return await self._changed(page, Forge(kind="own-key", via=via), proof=True)
                except NotSent as fault:
                    if via not in ("jku", "x5u"):
                        raise
                    untried = f". Addresses of keys (jku, x5u) weren't tried: {_short(fault)}"
                    return False

            return attempt

        ways = [(via, through(via)) for via in ("jwk", "jku", "x5u", "kid")]
        found = await self._first(ways, "the token's {} header makes the product trust our own key")
        if found:
            return found
        return judged("no_flaw", f"our own key is refused wherever the header names it{untried}")

    async def _weak_secret(self, page: Page) -> Judged:
        about = page.login.about
        if not (about and about.weak_secret):
            return judged("no_flaw", "its signing secret isn't on the list of weak ones")
        way = self._way(page, Forge(kind="weak-secret", digest=self._weak_list))
        reason = "its signing secret is on the list of weak ones, and a new token that we signed is"
        found = await self._first([("the new token", way)], f"{reason} accepted")
        return found or judged("inconclusive", f"{reason} refused. A person should look at this")

    # Contents that nobody signed

    async def _partner(self, page: Page) -> tuple[Login, SafeResponse]:
        """Another test account that can open the page too, and what it sees."""
        mine = page.login.account
        others = [one for one in self._allowed_here(page.route) if one.alias != mine.alias]
        others.sort(key=lambda one: one.role != mine.role)
        for account in others[:MOST_PARTNERS]:
            login = await self._login(account, page.login.source)
            if answered(reply := await self._see(page.route, login)):
                return login, reply
        raise ToolFault("this needs a second test account that can open the page")

    async def _edited(self, page: Page) -> _Found:
        other, theirs = await self._partner(page)
        forge = Forge(kind="edited", identity=other.session)

        async def attempt() -> bool | None:
            reply = await self._use(page, page.login, forge, proof=True)
            return page.shows(reply, theirs) or await self._opens(page, reply)

        flaw = "a token that was edited to name {} is accepted with its old signature"
        found = await self._first([(other.account.alias, attempt)], flaw)
        verdict = found or judged("no_flaw", "an edited token with its old signature is refused")
        return _Found("JWT-03", verdict, self._notes, (other.account.alias,))

    async def _unsigned(self, page: Page) -> _Found:
        """Any signature will do here. Show it with an edited token if a second account can help."""
        if page.unsigned:
            return page.unsigned
        way = self._way(page, Forge(kind="random-signature"))
        verdict = await self._first(
            [("random", way)], "the signature isn't checked: a {} one works"
        )
        found = _Found(
            "JWT-03", verdict or judged("inconclusive", "a random signature worked only once"),
            self._notes,
        )  # fmt: skip
        if found.judged.verdict == "flaw":
            random, self._notes = self._notes, Notes()
            try:
                edited = await self._edited(page)
            except ToolFault:
                edited = None
            if edited and edited.judged.verdict == "flaw":
                notes = Notes(
                    [*random.proof, *edited.notes.proof], [*random.control, *edited.notes.control]
                )
                reason = f"{found.judged.reason}, and {edited.judged.reason}"
                found = replace(edited, judged=judged("flaw", reason), notes=notes)
            page.unsigned = found
        return found

    # Tokens that should be over

    async def _after(self, page: Page) -> Judged:
        """The same unchanged token, after it expired or after its user signed out."""
        name = page.route.endpoint
        if name not in self._ended:
            pages = {case.page.route.endpoint: case.page for case in self.cases.values()}
            entry = next(iter(self.cases.values())).entry
            mine, self._notes = self._notes, Notes()
            try:
                end = self._sign_all_out if entry == "JWT-07" else self._wait_for_the_end
                await end([one for key, one in pages.items() if key not in self._ended])
            finally:
                self._notes = mine
        ended = self._ended[name]
        self._notes.control += ended.evidence
        if not ended.login:
            return judged("inconclusive", ended.trouble)
        login, signed_out = ended.login, name in self._signed_out
        when = "after sign-out" if signed_out else "after its end"

        async def attempt() -> bool | None:
            return await self._opens(page, await self._see(page.route, login, proof=True))

        found = await self._first([(when, attempt)], "the same token still works {}")
        return found or judged("no_flaw", f"the token is refused {when}")

    async def _open_before(self, page: Page, login: Login) -> _Ended:
        """It must work first, or a refusal later shows nothing."""
        before = len(self._notes.control)
        works = await self._opens(page, await self._see(page.route, login))
        evidence = tuple(self._notes.control[before:])
        if works:
            return _Ended(login, evidence)
        return _Ended(None, evidence, "the token didn't work before that either")

    async def _wait_for_the_end(self, pages: list[Page]) -> None:
        """Open every page, then wait once for all of them."""
        until = 0.0
        found: dict[str, _Ended] = {}
        for page in pages:
            login = await self._login(page.login.account, page.login.source)
            found[page.route.endpoint] = await self._open_before(page, login)
            until = max(until, login.arrived + (login.lasts or 0) + self._leeway + SETTLE)
        await self._pause(max(0.0, until - self._clock()))
        self._ended |= found

    async def _sign_all_out(self, pages: list[Page]) -> None:
        """One new session for each account opens all its pages, and then signs out."""
        for account in dict.fromkeys(page.login.account for page in pages):
            login = await self._new_login(account)
            found = {
                page.route.endpoint: await self._open_before(page, login)
                for page in pages
                if page.login.account == account
            }
            if not await self.sign_out(login.session):
                gone = _Ended(None, (), "the sign-out request itself failed")
                found = dict.fromkeys(found, gone)
            sign_out = self._notes.control[-1]
            self._ended |= {
                name: replace(one, evidence=(*one.evidence, sign_out))
                for name, one in found.items()
            }
            self._signed_out |= set(found)
        await self._pause(SETTLE)

    # Tokens for another system

    async def _foreign(self, page: Page) -> list[Login]:
        """Genuine tokens of the same account that name another issuer or audience."""
        mine = page.login.about
        found: list[Login] = []
        for source in (None, *self._sources):
            kind = (page.login.account.alias, source.endpoint if source else "")
            if kind == page.login.kind:
                continue
            old = self._known.logins.get(kind)
            try:
                one = old or await self._login(page.login.account, source)
            except NotSent:
                raise
            except ToolFault:
                continue
            if mine and one.about and _names_another(one.about, mine):
                found.append(one)
        return sorted(found, key=lambda one: -(one.lasts or 0))

    async def _other_system(self, page: Page) -> Judged:
        def with_token(login: Login) -> Callable[[], Awaitable[bool | None]]:
            async def attempt() -> bool | None:
                return await self._opens(page, await self._use(page, login, proof=True))

            return attempt

        ways = [(_meant_for(one), with_token(one)) for one in await self._foreign(page)]
        found = await self._first(ways, "it accepts a genuine token that is meant for {}")
        return found or judged("no_flaw", "genuine tokens that are meant for others are refused")


def _short(fault: ToolFault) -> str:
    return str(fault).partition("\nThe reply before")[0]


def _cannot_have(entry: str, page: Page) -> bool:
    """A public key and a shared secret exclude each other, and so do their flaws."""
    if not page.login.about or not page.checked:
        return False
    shared_secret = page.login.about.alg.startswith("HS")
    return shared_secret if entry == "JWT-02" else entry == "JWT-04" and not shared_secret


def _is_plain(route: Route) -> bool:
    return route.method == "GET" and not route.params and not route.query


def _names_another(one: TokenInfo, mine: TokenInfo) -> bool:
    issuer = bool(one.issuer) and one.issuer != mine.issuer
    return issuer or (bool(one.audience) and not set(one.audience) & set(mine.audience))


def _meant_for(login: Login) -> str:
    about = login.about
    assert about
    names = [", ".join(about.audience), f"issued by {about.issuer}" if about.issuer else ""]
    return " and ".join(name for name in names if name)
