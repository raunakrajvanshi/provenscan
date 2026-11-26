"""Keep testing gentle, and notice when the target is struggling."""

from statistics import median

from provenscan.gateway.models import MAX_DELAY_TESTS, Blocked
from provenscan.gateway.records import Run, Session

ERROR_WINDOW, ERROR_COUNT = 10, 5
SLOW_WINDOW = 5


def check_limits(db: Session, run: Run, now: float, endpoint: str, delay: float, size: int) -> None:
    limits = run.limits
    if size > limits.request_bytes:
        raise Blocked("limits", f"the request is larger than {limits.request_bytes} bytes")
    if now - run.started >= limits.run_minutes * 60:
        raise Blocked("limits", f"the run's {limits.run_minutes} minutes are over")
    if db.count_sends(run.id) >= limits.total:
        raise Blocked("limits", f"the run has used all {limits.total} requests")
    if db.count_sends(run.id, after=now - 1) >= limits.per_second:
        raise Blocked("rate", f"only {limits.per_second} requests a second, so try again shortly")
    if delay and db.count_sends(run.id, delays_at=endpoint) >= MAX_DELAY_TESTS:
        raise Blocked("limits", f"only {MAX_DELAY_TESTS} delay tests are allowed per endpoint")


def distress(db: Session, run: Run) -> str:
    """Say why the run should pause, or return an empty string."""
    replies = db.recent(run, ERROR_WINDOW)
    failed = sum(failed for _, failed in replies)
    if failed >= ERROR_COUNT:
        return f"{failed} of the last {len(replies)} requests failed"
    recent = [seconds for seconds, _ in replies[:SLOW_WINDOW]]
    if len(recent) == SLOW_WINDOW and median(recent) > run.limits.slow_seconds:
        return f"replies now take about {median(recent):.1f} seconds"
    return ""
