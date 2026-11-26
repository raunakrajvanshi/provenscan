"""Risky requests wait here for a person. One approval lets one exact request through once."""

import uuid
from typing import Any

from provenscan.gateway.models import Blocked
from provenscan.gateway.records import Hold, Run, Session

WAIT_SECONDS = 15 * 60
MAX_WAITING = 20


def expire(db: Session, now: float) -> None:
    """No answer means no. An approval that isn't used in time also ends."""
    for state in ("pending", "approved"):
        for hold in db.holds(state=state):
            if now - hold.since >= WAIT_SECONDS:
                db.set_hold(hold.id, "timed out", now)
                db.log(now, "timeout", run=hold.run_id, hold=hold.id, was=state)


def use(
    db: Session, run: Run, digest: str, shown: dict[str, Any], now: float, *, go: bool
) -> Hold | None:
    """Return None if a person approved this exact request, or the hold it's waiting on.

    `go` spends the approval. Without it, this only looks.
    """
    expire(db, now)
    earlier = db.holds(run_id=run.id, digest=digest)
    hold = earlier[-1] if earlier else None
    if hold is None or hold.state == "used":
        if len(db.holds(run_id=run.id, state="pending")) >= MAX_WAITING:
            raise Blocked("approval", f"{MAX_WAITING} requests are already waiting for a person")
        hold = Hold(f"H-{uuid.uuid4().hex[:12]}", run.id, digest, "pending", now, shown)
        db.add_hold(hold)
        return hold
    if hold.state == "pending":
        return hold
    if hold.state == "approved":
        if go:
            db.set_hold(hold.id, "used", now)
        return None
    if hold.state == "rejected":
        raise Blocked("approval", "a person rejected this request")
    raise Blocked("approval", "nobody approved this request in time")
