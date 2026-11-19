from datetime import timedelta

import pytest

from provenscan.consent import lifecycle
from provenscan.consent.approvals import Approval
from provenscan.consent.lifecycle import State
from provenscan.consent.models import ConsentError, parse_details
from tests.consent_samples import LEAD, OWNER, START, request

DETAILS = parse_details(request())
END = DETAILS.ends_at
BEFORE, DURING = START - timedelta(hours=1), START + timedelta(hours=1)
BOTH = (
    Approval(kind="owner", by=OWNER, at=BEFORE),
    Approval(kind="security", by=LEAD, at=BEFORE),
)


@pytest.mark.parametrize("state", ["approved", "active"])
def test_the_clock_starts_and_ends_permission(state: State) -> None:
    assert lifecycle.at_time(state, DETAILS, START) == "active"
    assert lifecycle.at_time(state, DETAILS, END - timedelta(seconds=1)) == "active"
    assert lifecycle.at_time(state, DETAILS, END) == "expired"


@pytest.mark.parametrize("state", ["draft", "expired", "withdrawn"])
def test_the_clock_never_starts_anything_else(state: State) -> None:
    for moment in (BEFORE, DURING, END):
        assert lifecycle.at_time(state, DETAILS, moment) == state


def test_every_approval_is_needed() -> None:
    assert lifecycle.after_approval(DETAILS, BOTH[:1], DURING) == "draft"
    assert lifecycle.after_approval(DETAILS, BOTH, BEFORE) == "approved"
    assert lifecycle.after_approval(DETAILS, BOTH, DURING) == "active"


@pytest.mark.parametrize("state", ["draft", "approved", "active"])
def test_edits_return_to_draft_and_withdrawal_works(state: State) -> None:
    assert lifecycle.after_edit(state) == "draft"
    assert lifecycle.after_withdrawal(state) == "withdrawn"


@pytest.mark.parametrize("state", ["expired", "withdrawn"])
def test_finished_permissions_stay_finished(state: State) -> None:
    with pytest.raises(ConsentError):
        lifecycle.after_edit(state)
    with pytest.raises(ConsentError):
        lifecycle.after_withdrawal(state)
    with pytest.raises(ConsentError):
        lifecycle.check_can_approve(state, DETAILS, DURING)


def test_late_approval_is_refused() -> None:
    lifecycle.check_can_approve("draft", DETAILS, DURING)
    with pytest.raises(ConsentError, match="already passed"):
        lifecycle.check_can_approve("draft", DETAILS, END)
