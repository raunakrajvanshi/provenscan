from pathlib import Path

import pytest

from provenscan.gateway.limits import check_limits, distress
from provenscan.gateway.models import Blocked, Limits
from provenscan.gateway.records import Records, Run
from provenscan.gateway.risk import changes_data, endpoint, requested_delay, size


@pytest.fixture
def records(tmp_path: Path) -> Records:
    records = Records(tmp_path / "gateway.db")
    limits = Limits(per_second=2, total=6, run_minutes=1, request_bytes=100)
    with records.open() as db:
        db.add_run(Run("R", "C", "running", 1000, limits, {}, 0))
        db.add_run(Run("other", "C", "running", 1000, limits, {}, 0))
    return records


def attempt(records: Records, now: float, *, delay: float = 0, size: int = 1) -> None:
    with records.open() as db:
        [run] = db.runs("R")
        check_limits(db, run, now, "app/a", delay, size)
        db.finish_send(db.add_send("R", now, "app/a", delay), 0.1, failed=False)


def test_requests_a_second(records: Records) -> None:
    attempt(records, 1001)
    attempt(records, 1001.1)
    with pytest.raises(Blocked, match="2 requests a second"):
        attempt(records, 1001.9)
    attempt(records, 1002.05)


def test_total_size_and_run_time(records: Records) -> None:
    with pytest.raises(Blocked, match="larger than 100"):
        attempt(records, 1001, size=101)
    with pytest.raises(Blocked, match="minutes are over"):
        attempt(records, 1060)
    for number in range(6):
        attempt(records, 1002 + 2 * number)
    with pytest.raises(Blocked, match="all 6"):
        attempt(records, 1040)


def test_counts_survive_a_restart(records: Records, tmp_path: Path) -> None:
    for number in range(6):
        attempt(records, 1002 + 2 * number)
    with pytest.raises(Blocked, match="all 6"):
        attempt(Records(tmp_path / "gateway.db"), 1040)


def test_five_delay_tests_per_endpoint(records: Records) -> None:
    for number in range(5):
        attempt(records, 1002 + 2 * number, delay=2)
    with pytest.raises(Blocked, match="5 delay tests"):
        attempt(records, 1040, delay=1)
    attempt(records, 1040, delay=0)


def test_limits_can_only_be_lowered() -> None:
    for name in ("per_second", "total", "request_bytes", "run_minutes", "timeout_seconds"):
        with pytest.raises(ValueError, match=name):
            Limits.model_validate({name: 10**9})


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("/a?q=sleeping", 0),
        ("/a?q=1;SELECT+pg_sleep(2)--", 2),
        ("/a?q=%27%7C%7CPG_SLEEP(1.5)%7C%7C%27", 1.5),
        ("/a?q=1%20AND%20SLEEP(3)", 3),
        ("/a?q=pg_sleep(1)||pg_sleep(1)", 2),
        ("/a?q=WAITFOR%20DELAY%20'0:0:2'", 2),
        ("/a?q=pg_sleep(0)", 0),
    ],
)
def test_the_requested_delay_is_understood(text: str, seconds: float) -> None:
    assert requested_delay(text, {}, None) == seconds
    assert requested_delay("/", {"X": text}, None) == seconds
    assert requested_delay("/", {}, text) == seconds


@pytest.mark.parametrize(
    "text",
    ["pg_sleep(4)", "pg_sleep(2)+pg_sleep(2)", "pg_sleep(3-1)", "pg_sleep/**/(9)", "sleep(1e3)",
     "pg_sleep(length('aaaaaaaaa'))", "pg_sleep_for('5 minutes')", "benchmark(9999999,md5(1))",
     "%70g_sleep(9)", "%2570g_sleep(9)", "\\u0070g_sleep(9)", '"pg_sleep"(9)', "/*!sleep(9)*/",
     "waitfor delay '1:0:0'", "waitfor time '23:00'", "pg_sleep--x\n(9)", "dbms_lock.sleep(9)",
     "generate_series(1,100000000)", "pg_sleep(0003)||pg_sleep(1)"],
)  # fmt: skip
def test_long_or_unclear_delays_are_refused(text: str) -> None:
    for sent, headers, body in ((text, {}, None), ("/", {"X": text}, None), ("/", {}, text)):
        with pytest.raises(Blocked):
            requested_delay(sent, headers, body)


@pytest.mark.parametrize(
    "query",
    ["1;DROP TABLE users", "1;drop/**/table/**/users", "1%3bDELETE%20FROM%20x",
     "1;UPDATE x SET a=1",
     "1 INTO OUTFILE '/tmp/x'", "1;COPY x TO PROGRAM 'id'", "a&_method=DELETE",
     "1;CREATE TEMP TABLE x(a int)", "1;INSERT\nINTO x VALUES (1)", "1;EXEC xp_cmdshell 'id'"],
)  # fmt: skip
def test_reads_that_could_write_need_approval(query: str) -> None:
    assert changes_data("GET", f"/a?q={query}", {}, None)


def test_methods_that_need_approval() -> None:
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        assert changes_data(method, "/", {}, None)
    assert changes_data("GET", "/", {"X-HTTP-Method-Override": "DELETE"}, None)
    for harmless in ("/a?q='%20OR%201=1--", "/updates?set=1", "/a?q=1 UNION SELECT 'x',NULL--"):
        assert not changes_data("GET", harmless, {}, None)


def test_endpoints_group_ids_and_test_values() -> None:
    assert endpoint("http://a:1", "/notes/7/x") == "http://a:1/notes/*/x"
    assert endpoint("", "/notes/1%20OR%201=1") == endpoint("", "/notes/2")
    assert size("/a", {}, "é") == 2 + 2 + 2


def replies(records: Records, *seen: tuple[float, bool], run: str = "R") -> str:
    with records.open() as db:
        for seconds, failed in seen:
            db.finish_send(db.add_send(run, 1001, "app/a", 0), seconds, failed=failed)
        return distress(db, db.runs("R")[0])


def test_repeated_failures_are_noticed(records: Records) -> None:
    good, bad = (0.1, False), (0.1, True)
    assert not replies(records, bad, good, bad, good, bad, good, bad, good)
    assert replies(records, bad) == "5 of the last 9 requests failed"


def test_old_failures_and_other_runs_do_not_count(records: Records) -> None:
    good, bad = (0.1, False), (0.1, True)
    assert not replies(records, bad, bad, bad, bad, run="other")
    assert not replies(records, bad, bad, bad, bad, *[good] * 9, bad)


def test_slow_replies_are_noticed_but_one_slow_reply_is_not(records: Records) -> None:
    assert not replies(records, *[(0.1, False)] * 4, (9, False), (0.1, False))
    assert "about 3.0 seconds" in replies(records, *[(3, False)] * 3)


def test_a_resumed_run_gets_a_fresh_start(records: Records) -> None:
    assert replies(records, *[(0.1, True)] * 5)
    with records.open() as db:
        db.set_state("R", "running")
    assert not replies(records)
    assert replies(records, *[(0.1, True)] * 5)
