"""Noise, slowness and error pages are never proof."""

import json
import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from provenscan.checks.sqli.judge import (
    ROUNDS,
    ErrorRound,
    PairRounds,
    TimedResult,
    changing,
    judge_boolean,
    judge_error,
    judge_timing,
    shape,
    shows_database_error,
)
from provenscan.gateway.models import SafeResponse

T, F, OTHER = (200, ("n", 1)), (200, ("n", 0)), (500,)


def reply(body: object, status: int = 200, seconds: float = 0.1) -> SafeResponse:
    text = body if isinstance(body, str) else json.dumps(body)
    return SafeResponse(status=status, headers={}, body=text, truncated=False, seconds=seconds)


# True and false conditions


def test_each_condition_is_asked_three_times_in_mixed_order() -> None:
    assert ROUNDS.count(True) == ROUNDS.count(False) == 3
    assert list(ROUNDS) != sorted(ROUNDS) and list(ROUNDS) != sorted(ROUNDS, reverse=True)


@pytest.mark.parametrize(
    ("true", "false", "again", "escaped", "verdict"),
    [
        ((T, T, T), (F, F, F), T, F, "flaw"),
        ((T, T, T), (F, F, F), T, None, "flaw"),
        ((T, T, T), (T, T, T), T, T, "no_flaw"),
        ((T, T, F), (F, F, F), T, F, "inconclusive"),
        ((T, T, T), (F, F, OTHER), T, F, "inconclusive"),
        ((T, T, T), (F, F, F), F, F, "no_flaw"),  # it's the text that matters, not the logic
        ((T, T, T), (F, F, F), T, T, "no_flaw"),  # an ordinary value does the same
        ((T, T), (F, F), T, F, "inconclusive"),
        ((OTHER,) * 3, (F, F, F), OTHER, F, "no_flaw"),  # a filter refuses the true ones
    ],
)
def test_the_reply_must_follow_the_condition(
    true: tuple[object, ...], false: tuple[object, ...], again: object, escaped: object,
    verdict: str,
) -> None:  # fmt: skip
    rounds = PairRounds(true, false, again, escaped)  # type: ignore[arg-type]
    assert judge_boolean(rounds).verdict == verdict


@given(st.integers(0, 2**32), st.integers(2, 6))
def test_random_replies_are_a_flaw_only_if_all_eight_agree(seed: int, kinds: int) -> None:
    """Design property P2. A flaw needs eight replies that all agree with the condition."""
    pick = random.Random(seed)
    asked = [(200, pick.randrange(kinds)) for _ in range(8)]
    rounds = PairRounds(tuple(asked[:3]), tuple(asked[3:6]), asked[6], asked[7])
    if judge_boolean(rounds).verdict == "flaw":
        assert len({*asked[:3], asked[6]}) == 1 and len(set(asked[3:6])) == 1
        assert asked[0] != asked[3] and asked[7] != asked[0]


def test_values_that_always_change_are_left_out() -> None:
    one = reply({"id": 3, "request": "ab", "at": 1})
    two = reply({"id": 3, "request": "cd", "at": 2})
    ignore = changing(one, two)
    assert len(ignore) == 2 and shape(one, ignore=ignore) == shape(two, ignore=ignore)
    assert shape(one, ignore=ignore) != shape(reply({"id": 4, "request": "x", "at": 1}), (), ignore)


def test_our_own_words_in_a_reply_do_not_count_as_a_difference() -> None:
    one, two = reply({"asked": "a' AND '1'='1"}), reply({"asked": "a' AND '1'='2"})
    assert shape(one) != shape(two)
    assert shape(one, ["a' AND '1'='1"]) == shape(two, ["a' AND '1'='2"])
    usual, total = reply({"id": 3, "title": "Visit 3"}), reply({"id": 3, "title": "Visit 3"})
    assert shape(usual) == shape(total, ["4-1"], instead="3")
    assert shape(reply({"q": "3"})) == shape(reply({"q": "4-1"}), ["4-1"], instead="3")


def test_the_order_of_rows_and_the_status_are_part_of_a_reply() -> None:
    assert shape(reply([{"id": 1}, {"id": 2}])) != shape(reply([{"id": 2}, {"id": 1}]))
    assert shape(reply([], 200)) != shape(reply([], 404))
    assert shape(reply("a\nb")) != shape(reply("a\nc"))


# Waiting


def _probes(*pairs: tuple[float, float]) -> list[TimedResult]:
    return [TimedResult(asked, seconds) for asked, seconds in pairs]


NORMAL = [0.1, 0.12, 0.09, 0.11]


@pytest.mark.parametrize(
    ("probes", "verdict"),
    [
        (_probes((0, 0.1), (1, 1.1), (2, 2.15), (1, 1.12), (0, 0.1)), "flaw"),
        (_probes((0, 0.1), (1, 0.1)), "no_flaw"),
        (_probes((0, 2.1), (1, 2.1), (2, 2.1), (1, 2.1), (0, 2.1)), "inconclusive"),
        (_probes((0, 0.1), (1, 2.1), (2, 2.1), (1, 2.1), (0, 0.1)), "inconclusive"),
        (_probes((0, 0.1), (1, 1.1), (1, 1.1), (1, 1.1), (0, 0.1)), "inconclusive"),
        (_probes((1, 1.1), (2, 2.1), (1, 1.1)), "inconclusive"),  # zero was never tried
        (_probes((0, 0.1), (1, 1.1), (2, 2.1)), "inconclusive"),
        ([], "no_flaw"),
    ],
)
def test_the_wait_must_follow_what_was_asked(probes: list[TimedResult], verdict: str) -> None:
    assert judge_timing(NORMAL, probes).verdict == verdict


@pytest.mark.parametrize("normal", [[0.1, 0.1, 1.4, 0.1], [0.1, 0.1], []])
def test_unstable_ordinary_times_are_never_judged(normal: list[float]) -> None:
    good = _probes((0, 0.1), (1, 1.1), (2, 2.1), (1, 1.1), (0, 0.1))
    assert judge_timing(normal, good).verdict == "inconclusive"


@given(st.floats(0, 10), st.lists(st.floats(0, 0.3), min_size=9, max_size=9))
def test_a_product_that_is_slow_for_everything_is_not_a_flaw(
    slow: float, noise: list[float]
) -> None:
    """Design property P3."""
    normal = [slow + extra for extra in noise[:4]]
    asked = (0, 1, 2, 1, 0)
    probes = [TimedResult(a, slow + n) for a, n in zip(asked, noise[4:], strict=True)]
    assert judge_timing(normal, probes).verdict != "flaw"


# Errors

BROKEN = reply("Database error: unterminated quoted string at or near \"'north''\"", 500)
FINE, REFUSED = reply([]), reply({"detail": "Bad input"}, 400)


@pytest.mark.parametrize(
    ("rounds", "verdict"),
    [
        ([(FINE, BROKEN, FINE)] * 2, "flaw"),
        ([(FINE, BROKEN, BROKEN)] * 2, "inconclusive"),
        ([(FINE, BROKEN, reply("Help: what 'syntax error at or near' means"))] * 2, "inconclusive"),
        ([(FINE, BROKEN, REFUSED)] * 2, "inconclusive"),
        ([(FINE, BROKEN, FINE), (FINE, FINE, FINE)], "inconclusive"),
        ([(FINE, reply("Server error", 500), FINE)] * 2, "no_flaw"),
        ([(FINE, FINE, FINE)] * 2, "no_flaw"),
        ([(REFUSED, BROKEN, FINE)] * 2, "inconclusive"),
        ([(BROKEN, BROKEN, BROKEN)] * 2, "inconclusive"),
    ],
)
def test_an_error_alone_is_only_a_lead(
    rounds: list[tuple[SafeResponse, SafeResponse, SafeResponse]], verdict: str
) -> None:
    assert judge_error([ErrorRound(*one) for one in rounds]).verdict == verdict


@pytest.mark.parametrize(
    "text",
    ["ERROR: syntax error at or near \"'\"", "You have an error in your SQL syntax",
     "ORA-01756: quoted string not properly terminated", "Unclosed quotation mark after",
     'near "x": syntax error', "SQLSTATE[42601]"],
)  # fmt: skip
def test_errors_of_common_databases_are_recognised(text: str) -> None:
    assert shows_database_error(reply(text, 500))


@pytest.mark.parametrize("text", ["Something went wrong", "Invalid syntax in filter", "Order 5"])
def test_other_errors_are_not_called_database_errors(text: str) -> None:
    assert not shows_database_error(reply(text, 500))
