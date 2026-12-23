"""Decide on each request, send it if every rule agrees, and log what happened.

Rules run in a fixed order: stop state, consent, scope, method, limits, approval. The first "no"
ends it. Any fault is also a "no".
"""

import ipaddress
import json
import logging
import secrets
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError

from provenscan.consent.service import ConsentService
from provenscan.gateway import approvals, limits, risk
from provenscan.gateway.accounts import Account, Accounts, SignIn
from provenscan.gateway.addresses import Resolver, approved_address, look_up, pin
from provenscan.gateway.models import (
    Blocked,
    GatewayRequest,
    GatewayResult,
    SafeResponse,
    SignInAttempt,
    TokenInfo,
)
from provenscan.gateway.records import Hold, Records, Run, Session
from provenscan.gateway.redaction import GONE, Redactor
from provenscan.gateway.scope import (
    Address,
    check_consent,
    check_headers,
    check_method,
    check_scope,
    parse_url,
)
from provenscan.gateway.sender import Reply, Sender, redirect, send
from provenscan.gateway.tokens import ForgeError, OwnKey, describe, forge

MAX_REDIRECTS = 5
SESSION_SECONDS = 5 * 60
_KEPT_HEADERS = ("content-type", "location", "www-authenticate", "allow", "cache-control")
_CREDENTIALS = ("authorization", "cookie")
_log = logging.getLogger(__name__)


@dataclass(frozen=True)
class _Passed:
    """Every rule agreed, and the decision is already in the log."""

    run: Run
    address: Address
    ip: str
    delay: float
    rule: str
    send_id: int
    evidence_id: str


@dataclass(frozen=True)
class _Outcome:
    result: GatewayResult
    address: Address | None = None
    reply: Reply | None = None


@dataclass(frozen=True)
class _Kept:
    """A session's token. It never leaves this process, except to the target."""

    text: str = field(repr=False)
    info: TokenInfo | None


class Gateway:
    def __init__(
        self,
        records: Records,
        consent: ConsentService,
        accounts: Accounts | None = None,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        resolve: Resolver = look_up,
        sender: Sender = send,
        allow_loopback: bool = False,
    ) -> None:
        self._records, self._consent, self._accounts = records, consent, accounts
        self._clock, self._resolve, self._sender = clock, resolve, sender
        self._allow_loopback = allow_loopback
        self._sessions: dict[tuple[str, str], tuple[str, float, str]] = {}
        self._opened: dict[tuple[str, str], _Kept] = {}
        self._keys: dict[str, OwnKey] = {}
        passwords = accounts.accounts.values() if accounts else ()
        self._redact = Redactor(a.password.get_secret_value() for a in passwords)

    def handle(self, raw: object) -> GatewayResult:
        """Answer one request from the tester. This never raises."""
        try:
            request = GatewayRequest.model_validate(raw)
        except (ValidationError, ValueError, RecursionError):
            return self._blocked(None, Blocked("malformed", "the request isn't in the right form"))
        last: SafeResponse | None = None
        for _ in range(MAX_REDIRECTS + 1):
            outcome = self._one(request)
            result = outcome.result
            if result.decision != "allowed":  # if a redirect led here, show it
                return result.model_copy(update={"response": last})
            hop = outcome.address and outcome.reply and redirect(
                outcome.address, request.method, outcome.reply
            )  # fmt: skip
            if not hop:
                return result
            last = result.response
            try:
                request = self._next(request, hop.method, hop.url, same_origin=hop.same_origin)
            except ValidationError:
                no = Blocked("scope", "the redirect leads to an address in an odd form")
                return self._blocked(request, no, last)
        return self._blocked(request, Blocked("scope", "there were too many redirects"), last)

    @staticmethod
    def _next(
        request: GatewayRequest, method: str, url: str, *, same_origin: bool
    ) -> GatewayRequest:
        """The redirect as a new request. Credentials stay with the address they were meant for."""
        headers = {
            name: value
            for name, value in request.headers.items()
            if same_origin or name.lower() not in _CREDENTIALS
        }
        return GatewayRequest(
            run_id=request.run_id, check_id=request.check_id, method=method, url=url,
            headers=headers, as_account=request.as_account if same_origin else None,
            new_session=request.new_session and same_origin,
            session=request.session if same_origin else None,
            forge=request.forge if same_origin and method in ("GET", "HEAD") else None,
            body=request.body if method == request.method else None,
        )  # fmt: skip

    def _one(self, request: GatewayRequest, *, signing_in: bool = False) -> _Outcome:
        name: str | None = None
        try:
            headers = dict(request.headers)
            if request.as_account:
                # Don't sign in for a request that the rules would refuse anyway.
                early = self._decide(request, signing_in=False, go=False)
                if isinstance(early, Hold):
                    return _Outcome(self._held(early))
                token, name = self._session(request)
                headers["Authorization"] = f"Bearer {token}"
            if request.session:
                name, token = request.session, self._kept(request.run_id, request.session).text
                if request.forge:
                    # Don't make or publish anything for a request that the rules would refuse.
                    self._decide(request, signing_in=False, go=False)
                    token = self._forged(request, token)
                headers["Authorization"] = f"Bearer {token}"
            if request.attempt:
                headers["Content-Type"] = "application/json"
            passed = self._decide(request, signing_in=signing_in, go=True)
            if isinstance(passed, Hold):
                return _Outcome(self._held(passed))
            assert passed is not None
        except Blocked as no:
            return _Outcome(self._blocked(request, no))
        except Exception:  # any fault at all means no
            _log.exception("the gateway had a fault")
            no = Blocked("internal-error", "the gateway had a fault, so this wasn't sent")
            return _Outcome(self._blocked(request, no))
        try:
            sent = self._send(request, headers, passed)
            if not (request.attempt or request.keep_token):
                sent = replace(sent, result=sent.result.model_copy(update={"session": name}))
            kept = self._opened.get((request.run_id, sent.result.session or ""))
            about = {"token": kept.info if kept else None}
            return replace(sent, result=sent.result.model_copy(update=about))
        except Exception:
            _log.exception("the gateway had a fault after sending")
            no = Blocked("internal-error", "this was sent, but the reply couldn't be recorded")
            return _Outcome(self._blocked(request, no))

    # Deciding

    @staticmethod
    def _running(db: Session, run_id: str) -> Run:
        found = db.runs(run_id)
        if not found:
            raise Blocked("stop", "there is no run with this ID")
        if found[0].state != "running":
            raise Blocked("stop", f"this run is {found[0].state}")
        return found[0]

    def _decide(
        self, request: GatewayRequest, *, signing_in: bool, go: bool
    ) -> _Passed | Hold | None:
        """Apply every rule. With `go`, also log and count the request, so it must then be sent."""
        try:
            with self._records.open() as db:
                run = self._running(db, request.run_id)
        except Blocked:
            self._forget(request.run_id)
            raise
        with self._records.open() as db:
            approvals.expire(db, self._now())
        decision = check_consent(self._consent, run.consent_id)
        address = parse_url(request.url)
        check_scope(address, decision.targets, decision.off_limits)
        check_headers(request.headers)
        signed_in = request.as_account or request.session or request.attempt
        if signed_in and any(h.lower() in _CREDENTIALS for h in request.headers):
            raise Blocked("headers", "use either an account or your own credential, not both")
        if request.attempt:
            self._account(request.attempt.account)
        ip = approved_address(
            address.host, address.port, run.pins.get(address.host, []), self._resolve,
            allow_loopback=self._allow_loopback,
        )  # fmt: skip
        check_method(request.method)
        written = request.attempt.ending if request.attempt else request.body
        parts = (address.sent, request.headers, written)
        delay = risk.requested_delay(*parts)
        endpoint = risk.endpoint(address.origin, address.path)
        why = "" if signing_in else risk.changes_data(request.method, *parts)
        with self._records.open() as db:
            now = self._now()
            # Look again inside the transaction: a stop may have arrived since.
            run = self._running(db, request.run_id)
            limits.check_limits(db, run, now, endpoint, delay, risk.size(*parts))
            if why:
                shown = {"why": why, **self._shown(request)}
                digest = self._digest(db, request)
                if hold := approvals.use(db, run, digest, shown, now, go=go):
                    self._note(db, request, "held", "approval", hold=hold.id)
                    return hold
            if not go:
                return None
            evidence_id = f"E-{uuid.uuid4().hex[:12]}"
            send_id = db.add_send(run.id, now, endpoint, delay)
            rule = "sign-in" if signing_in else "approved" if why else "in-scope"
            self._note(db, request, "allowed", rule, evidence=evidence_id)
            return _Passed(run, address, ip, delay, rule, send_id, evidence_id)

    # Sending

    def _send(
        self, request: GatewayRequest, headers: Mapping[str, str], passed: _Passed
    ) -> _Outcome:
        text = self._filled(request.attempt) if request.attempt else request.body
        body = None if text is None else text.encode()
        reply = self._sender(
            passed.address, passed.ip, request.method, headers, body, passed.run.limits
        )
        if reply.status == 401 and request.as_account and not request.new_session:
            self._sessions.pop(
                (request.run_id, request.as_account), None
            )  # sign in afresh next time
        opens = request.attempt or request.keep_token
        opened = self._open_session(request.run_id, reply) if opens else None
        response = self._safe(reply) if reply.status is not None else None
        failed = reply.status is None or reply.status >= 500
        with self._records.open() as db:
            now = self._now()
            seconds = max(0.0, reply.seconds - passed.delay)
            db.finish_send(passed.send_id, seconds, failed=failed)
            evidence = {
                "request": self._shown(request),
                "response": response.model_dump() if response else None,
                "note": reply.note,
            }
            digest = db.add_evidence(passed.evidence_id, evidence)
            db.log(now, "reply", run=passed.run.id, check=request.check_id, status=reply.status,
                   seconds=round(reply.seconds, 3), evidence=passed.evidence_id,
                   evidence_digest=digest, note=reply.note or None)  # fmt: skip
            [run] = db.runs(passed.run.id)
            if run.state == "running" and (trouble := limits.distress(db, run)):
                db.set_state(run.id, "paused")
                db.log(now, "pause", run=run.id, reason=trouble)
        result = GatewayResult(
            decision="allowed", rule=passed.rule, evidence_id=passed.evidence_id, response=response,
            reason=reply.note or "sent", session=opened,
        )  # fmt: skip
        return _Outcome(result, passed.address, reply)

    def _safe(self, reply: Reply) -> SafeResponse:
        return SafeResponse(
            status=reply.status or 0,
            headers={
                name.lower(): self._redact.secrets(value)
                for name, value in reply.headers.items()
                if name.lower() in _KEPT_HEADERS
            },
            body=self._redact.secrets(reply.body.decode(errors="replace")),
            truncated=reply.truncated,
            seconds=round(reply.seconds, 3),
        )

    def _account(self, alias: str) -> tuple[Account, SignIn]:
        if self._accounts is None or alias not in self._accounts.accounts:
            raise Blocked("account", "there is no test account with this alias")
        return self._accounts.accounts[alias], self._accounts.sign_in

    def _filled(self, attempt: SignInAttempt) -> str:
        account, _ = self._account(attempt.account)
        right = account.password.get_secret_value()
        password = right if attempt.password == "right" else f"wrong-{secrets.token_urlsafe(12)}"
        return json.dumps({attempt.username_field: account.username + attempt.ending,
                           attempt.password_field: password})  # fmt: skip

    def _open_session(self, run_id: str, reply: Reply) -> str | None:
        """Keep the token in a reply, and give the session a harmless name."""
        assert self._accounts is not None
        try:
            token = json.loads(reply.body)[self._accounts.sign_in.token_field]
        except (ValueError, KeyError, TypeError):
            return None
        if reply.status is None or reply.status >= 300 or not isinstance(token, str) or not token:
            return None
        return self._keep(run_id, token)

    # Tokens

    def _keep(self, run_id: str, token: str) -> str:
        self._redact.learn(token)
        with self._records.open() as db:
            going = {run.id for run in db.runs() if run.state in ("running", "paused")}
        for old in {run for run, _ in self._opened} - going - {run_id}:
            self._forget(old)
        name = f"S-{uuid.uuid4().hex[:8]}"
        self._opened[run_id, name] = _Kept(token, describe(token, self._now()))
        return name

    def _kept(self, run_id: str, name: str) -> _Kept:
        if not (kept := self._opened.get((run_id, name))):
            raise Blocked("account", "this run opened no session of this name")
        return kept

    def _forget(self, run_id: str) -> None:
        """Wipe a run's tokens and keys. They were only ever in memory."""
        self._keys.pop(run_id, None)
        for sessions in (self._opened, self._sessions):
            for key in [key for key in sessions if key[0] == run_id]:
                sessions.pop(key, None)

    def _forged(self, request: GatewayRequest, token: str) -> str:
        assert request.forge
        how, host = request.forge, self._accounts.key_host if self._accounts else ""
        other = self._kept(request.run_id, how.identity).text if how.identity else ""
        key = self._keys.setdefault(request.run_id, OwnKey()) if how.kind == "own-key" else None
        try:
            made = forge(token, how, other=other, own_key=key, key_host=host)
        except ForgeError as error:
            raise Blocked("forge", str(error)) from None
        for path, content in made.publish.items():
            self._publish(request.run_id, host, path, content)
        self._redact.learn(made.text)
        return made.text

    def _publish(self, run_id: str, host: str, path: str, content: bytes) -> None:
        """Put our own public key on our own key host, which must be on a private network."""
        address = parse_url(host.rstrip("/") + path)
        ip = pin(address.host, address.port, self._resolve, allow_loopback=self._allow_loopback)[0]
        if not ipaddress.ip_address(ip).is_private:
            raise Blocked("forge", "the key host isn't on a private network")
        with self._records.open() as db:
            limits = self._running(db, run_id).limits
            db.log(self._now(), "publish", run=run_id, where=address.origin, bytes=len(content))
        reply = self._sender(address, ip, "PUT", {}, content, limits)
        if reply.status is None or reply.status >= 300:
            raise Blocked("forge", "the key host didn't take the test key")

    # Signing in

    def _session(self, request: GatewayRequest) -> tuple[str, str]:
        """Sign in as the alias, or reuse a recent session. The tester never sees the token.

        Return the token, and a name for the session that the tester may see."""
        alias = request.as_account or ""
        key = (request.run_id, alias)
        now = self._now()
        token, until, name = self._sessions.get(key, ("", 0.0, ""))
        if token and now < until and not request.new_session:
            return token, name
        account, how = self._account(alias)
        body = {how.username_field: account.username,
                how.password_field: account.password.get_secret_value()}  # fmt: skip
        outcome = self._one(
            GatewayRequest(
                run_id=request.run_id, check_id="sign-in", method="POST", url=how.url,
                headers={"Content-Type": "application/json"}, body=json.dumps(body),
            ),
            signing_in=True,
        )  # fmt: skip
        if outcome.result.decision != "allowed":
            raise Blocked(outcome.result.rule, f"sign-in was refused: {outcome.result.reason}")
        try:
            assert outcome.reply is not None and outcome.reply.status == 200
            token = json.loads(outcome.reply.body)[how.token_field]
            assert isinstance(token, str) and token
        except (AssertionError, ValueError, KeyError, TypeError):
            raise Blocked("account", f"the target didn't sign in {alias}") from None
        name = self._keep(request.run_id, token)
        if not request.new_session:
            self._sessions[key] = (token, now + SESSION_SECONDS, name)
        return token, name

    # Recording

    def _now(self) -> float:
        return self._clock().timestamp()

    @staticmethod
    def _digest(db: Session, request: GatewayRequest) -> str:
        return db.digest(request.model_dump(mode="json"))

    def _shown(self, request: GatewayRequest) -> dict[str, Any]:
        """The request as a person may read it, without secrets."""
        clean = self._redact.secrets
        return {
            "check": request.check_id,
            "account": request.as_account,
            "new_session": request.new_session,
            "attempt": request.attempt.model_dump() if request.attempt else None,
            "session": request.session,
            "keep_token": request.keep_token,
            "forge": request.forge.model_dump(exclude_defaults=True) if request.forge else None,
            "method": request.method,
            "url": clean(request.url),
            "headers": {
                name: GONE if name.lower() in _CREDENTIALS else clean(value)
                for name, value in request.headers.items()
            },
            "body": None if request.body is None else clean(request.body),
        }

    def _where(self, url: str) -> str:
        """For the log: the endpoint, without IDs, test values or anything from the query."""
        try:
            address = parse_url(url)
            return self._redact.everything(risk.endpoint(address.origin, address.path))
        except Blocked:
            return "an address in an odd form"

    def _note(
        self, db: Session, request: GatewayRequest | None, decision: str, rule: str, **more: object
    ) -> None:
        details: dict[str, object] = {}
        if request is not None:
            details = {
                "run": request.run_id, "check": request.check_id, "account": request.as_account,
                "method": request.method, "where": self._where(request.url),
                "request": self._digest(db, request),
            }  # fmt: skip
        db.log(self._now(), "request", **details, decision=decision, rule=rule, **more)

    @staticmethod
    def _held(hold: Hold) -> GatewayResult:
        return GatewayResult(
            decision="held", rule="approval", hold_id=hold.id,
            reason="a person must approve this. Send exactly the same request again afterwards",
        )  # fmt: skip

    def _blocked(
        self, request: GatewayRequest | None, no: Blocked, last: SafeResponse | None = None
    ) -> GatewayResult:
        try:
            with self._records.open() as db:
                self._note(db, request, "blocked", no.rule, reason=no.reason)
        except Exception:
            _log.critical("a blocked request couldn't be logged", exc_info=True)
        return GatewayResult(decision="blocked", rule=no.rule, reason=no.reason, response=last)
