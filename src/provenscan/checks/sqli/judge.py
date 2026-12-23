"""Judge replies to database tests. One odd reply is never proof, and neither is an error."""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from statistics import median

from provenscan.checks.rbac.compare import AccessVerdict as Judged
from provenscan.checks.rbac.compare import answered, data, pairs
from provenscan.checks.shared import Verdict
from provenscan.gateway.models import SafeResponse

ROUNDS = (True, False, False, True, True, False)  # each condition three times, in mixed order
# How much normal replies may differ, and how far a delay may be from what was asked, in seconds.
UNSTABLE, EARLY, LATE = 0.5, 0.15, 0.6
_DATABASE_ERROR = re.compile(
    r"syntax error at or near|unterminated quoted (?:string|identifier)|SQLSTATE|PG::\w*Error"
    r"|psycopg|invalid input syntax for type|error in your SQL syntax|MySQLSyntaxError"
    r"|unclosed quotation mark|incorrect syntax near|quoted string not properly terminated"
    r"|\bORA-\d{5}|unrecognized token|SQLITE_ERROR|sqlite3?\.\w*Error"
    r"|near \"[^\"]*\": syntax error",
    re.IGNORECASE,
)

Shape = tuple[object, ...]


def judged(verdict: Verdict, reason: str) -> Judged:
    assert verdict in ("flaw", "no_flaw", "inconclusive", "needs_owner")
    return Judged(verdict=verdict, reason=reason)


def shows_database_error(reply: SafeResponse) -> bool:
    return bool(_DATABASE_ERROR.search(reply.body))


def _parts(reply: SafeResponse) -> list[tuple[str, object]]:
    """The reply as named values, or as numbered lines if it isn't JSON."""
    if (found := data(reply)) is not None:
        return list(pairs(found))
    return [(str(n), line) for n, line in enumerate(reply.body.splitlines())]


def changing(first: SafeResponse, second: SafeResponse) -> frozenset[str]:
    """Names of values that differ between two equal requests, such as a time or a request ID."""
    one, two = _parts(first), _parts(second)
    if len(one) != len(two):
        return frozenset()
    return frozenset(a[0] for a, b in zip(one, two, strict=True) if a[0] == b[0] and a[1] != b[1])


def shape(
    reply: SafeResponse, sent: Iterable[str] = (), ignore: frozenset[str] = frozenset(),
    instead: str = "\0",
) -> Shape:  # fmt: skip
    """What a reply says, in order, without what always changes.

    If the page repeats a text that was sent, `instead` stands there."""
    words = sorted((word for word in sent if word), key=len, reverse=True)

    def plain(value: object) -> object:
        if isinstance(value, str):
            for word in words:
                value = value.replace(word, instead)
        return value

    return (reply.status, *((n, plain(v)) for n, v in _parts(reply) if n not in ignore))


@dataclass(frozen=True)
class ErrorRound:
    normal: SafeResponse
    broken: SafeResponse
    escaped: SafeResponse


def judge_error(rounds: Sequence[ErrorRound]) -> Judged:
    """The error must come with the broken text, and never with the correctly written one."""
    if not all(answered(r.normal) for r in rounds):
        return judged("inconclusive", "an ordinary value doesn't get an ordinary reply")
    broken = [shows_database_error(r.broken) for r in rounds]
    control = [shows_database_error(r.escaped) or shows_database_error(r.normal) for r in rounds]
    if any(control):
        reason = "a database error also comes without a broken command, so it's only a lead"
        return judged("inconclusive", reason)
    if any(broken) and not all(broken):
        return judged("inconclusive", "a database error came once, but not each time")
    if all(broken) and all(answered(r.escaped) for r in rounds):
        return judged("flaw", "one extra quote causes a database error, and a doubled one doesn't")
    if all(broken):
        return judged("inconclusive", "the doubled quote is refused too, so the error is a lead")
    if all(r.broken.status != r.escaped.status for r in rounds):
        reason = "an extra quote changes the reply, but no database error shows. That's only a lead"
        return judged("no_flaw", reason)
    return judged("no_flaw", "an extra quote causes no database error")


@dataclass(frozen=True)
class PairRounds:
    """Replies to a true and a false condition, asked in the order of `ROUNDS`."""

    true: tuple[Shape, ...]
    false: tuple[Shape, ...]
    another_true: Shape
    escaped: Shape | None = None
    """The same text as an ordinary value, if there is such a thing here."""


def _accepted(reply: Shape) -> bool:
    return isinstance(reply[0], int) and 200 <= reply[0] < 300


def judge_boolean(rounds: PairRounds, what: str = "reply") -> Judged:
    """The answer must depend on the condition, and only on the condition, every time."""
    true, false = set(rounds.true), set(rounds.false)
    if len(rounds.true) < 3 or len(rounds.false) < 3:
        return judged("inconclusive", "the pair wasn't repeated 3 times")
    if true == false:
        return judged("no_flaw", f"true and false conditions give the same {what}")
    if len(true) > 1 or len(false) > 1:
        return judged("inconclusive", f"the {what} changes even when the condition doesn't")
    if not _accepted(rounds.true[0]):
        return judged("no_flaw", "the true condition is refused, as a filter would do")
    if rounds.another_true not in true:
        return judged("no_flaw", "two true conditions give different replies, so it isn't logic")
    if rounds.escaped in true:
        return judged("no_flaw", "the same text as an ordinary value gives that reply too")
    return judged("flaw", f"the {what} follows a true or false condition, 3 times out of 3")


@dataclass(frozen=True)
class TimedResult:
    asked: float
    """Seconds that the database was asked to wait."""
    seconds: float


def unstable(normal: Sequence[float]) -> bool:
    return len(normal) < 3 or max(normal) - min(normal) > UNSTABLE


def follows(normal: Sequence[float], probe: TimedResult) -> bool:
    extra = probe.seconds - median(normal)
    return probe.asked - EARLY <= extra <= probe.asked + LATE


def judge_timing(normal: Sequence[float], probes: Sequence[TimedResult]) -> Judged:
    """The extra time must follow the time that was asked for, including zero."""
    if unstable(normal):
        return judged("inconclusive", "ordinary replies take too different times to compare")
    waits = [probe for probe in probes if probe.asked]
    if not waits or all(p.seconds - median(normal) < p.asked - EARLY for p in waits):
        return judged("no_flaw", "the reply doesn't wait when the database is asked to")
    if not all(follows(normal, probe) for probe in probes):
        return judged("inconclusive", "the time doesn't follow what was asked for")
    if len(waits) < 3 or len({probe.asked for probe in waits}) < 2 or len(waits) == len(probes):
        return judged("inconclusive", "too few waits were tried to be sure")
    times = ", ".join(f"{p.asked:g} s took {p.seconds:.1f} s" for p in probes)
    return judged("flaw", f"the reply waits as long as the database is asked to: {times}")
