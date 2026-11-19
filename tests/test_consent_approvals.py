from typing import Any

import pytest

from provenscan.consent.approvals import Approval, ApprovalKind, check, missing, required
from provenscan.consent.models import ConsentError, parse_details
from tests.consent_samples import LEAD, OTHER_LEAD, OWNER, START, request

LEADS = (LEAD, OTHER_LEAD)


def approval(kind: ApprovalKind, by: str, reference: str | None = None) -> Approval:
    return Approval(kind=kind, by=by, at=START, reference=reference)


@pytest.mark.parametrize(
    ("option", "client_owned", "expected"),
    [
        (1, False, {"owner", "security"}),
        (1, True, {"owner", "security", "client"}),
        (2, False, {"owner", "security", "code_sharing"}),
        (2, True, {"owner", "security", "code_sharing", "client"}),
    ],
)
def test_required_approvals(option: int, client_owned: bool, expected: set[str]) -> None:
    details = parse_details(request(option, client_owned=client_owned))
    assert required(details) == expected
    assert missing(details, (approval("owner", OWNER),)) == expected - {"owner"}


@pytest.mark.parametrize(
    ("kind", "by", "changes", "message"),
    [
        ("owner", LEAD, {}, "only the owner"),
        ("security", "Random Person", {}, "only a security lead"),
        ("code_sharing", LEAD, {}, "doesn't need"),
        ("client", OWNER, {}, "doesn't need"),
        ("client", OWNER, {"client_owned": True}, "needs a reference"),
    ],
)
def test_wrong_approvals_are_refused(
    kind: ApprovalKind, by: str, changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(ConsentError, match=message):
        check(parse_details(request(**changes)), (), approval(kind, by), LEADS)


def test_code_sharing_needs_a_security_lead() -> None:
    details = parse_details(request(2))
    with pytest.raises(ConsentError, match="only a security lead"):
        check(details, (), approval("code_sharing", OWNER), LEADS)
    check(details, (), approval("code_sharing", LEAD), LEADS)


def test_an_approval_counts_once() -> None:
    given = (approval("owner", OWNER),)
    with pytest.raises(ConsentError, match="already given"):
        check(parse_details(request()), given, approval("owner", OWNER), LEADS)


@pytest.mark.parametrize("spelling", [OWNER, "olive owner", " Olive  Owner ", "Ｏlive Owner"])
@pytest.mark.parametrize("first", ["owner", "security"])
def test_one_person_cannot_give_both_approvals(first: ApprovalKind, spelling: str) -> None:
    """Even an owner who is also a security lead needs a second person."""
    second: ApprovalKind = "security" if first == "owner" else "owner"
    given = (approval(first, OWNER),)
    leads = (*LEADS, OWNER)
    with pytest.raises(ConsentError, match="different people"):
        check(parse_details(request()), given, approval(second, spelling), leads)
