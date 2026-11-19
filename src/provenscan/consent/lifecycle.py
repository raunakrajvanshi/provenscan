"""The states a permission can be in, and the only ways to move between them."""

from datetime import datetime
from typing import Literal

from provenscan.consent.approvals import Approval, missing
from provenscan.consent.models import ConsentDetails, ConsentError

State = Literal["draft", "approved", "active", "expired", "withdrawn"]
FINAL: frozenset[State] = frozenset({"expired", "withdrawn"})


def at_time(state: State, details: ConsentDetails, now: datetime) -> State:
    """Approved permissions start and end by the clock. Nothing else changes with time."""
    if state not in ("approved", "active"):
        return state
    if now >= details.ends_at:
        return "expired"
    return "active" if now >= details.starts_at else "approved"


def after_approval(details: ConsentDetails, given: tuple[Approval, ...], now: datetime) -> State:
    if missing(details, given):
        return "draft"
    return at_time("approved", details, now)


def check_can_approve(state: State, details: ConsentDetails, now: datetime) -> None:
    if state != "draft":
        raise ConsentError(f"only a draft can be approved, and this permission is {state}")
    if now >= details.ends_at:
        raise ConsentError("the end time has already passed, so change the dates first")


def after_edit(state: State) -> State:
    """Any change needs new approvals. A finished permission can't be brought back."""
    if state in FINAL:
        raise ConsentError(f"this permission is {state}, so create a new one")
    return "draft"


def after_withdrawal(state: State) -> State:
    if state in FINAL:
        raise ConsentError(f"this permission is already {state}")
    return "withdrawn"
