from typing import Any

import pytest

from provenscan.consent.models import ConsentError, parse_details
from tests.consent_samples import request


@pytest.mark.parametrize("option", [1, 2])
def test_complete_requests_are_accepted(option: int) -> None:
    details = parse_details(request(option))
    assert details.project == "Clinic booking app"
    assert (details.code_scope is not None) == (option == 2)


@pytest.mark.parametrize("field", sorted(request()))
def test_each_missing_field_is_named(field: str) -> None:
    data = request()
    del data[field]
    with pytest.raises(ConsentError, match=rf"{field}: missing"):
        parse_details(data)


def test_all_problems_are_named_at_once() -> None:
    data = request(owner=" ", areas=[])
    del data["emergency_contact"]
    with pytest.raises(ConsentError) as caught:
        parse_details(data)
    assert all(name in str(caught.value) for name in ("owner", "areas", "emergency_contact"))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"option": "product_docs_code"}, "needs code_scope"),
        ({"code_scope": request(2)["code_scope"]}, "can't include code_scope"),
        ({"areas": ["ssrf"]}, "areas"),
        ({"surprise": 1}, "surprise"),
        ({"starts_at": "2031-03-03T09:00:00"}, "timezone"),
    ],
)
def test_option_rules_and_unknown_values(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ConsentError, match=message):
        parse_details(request(**changes))


@pytest.mark.parametrize("commit", ["main", "abc1234", "A" * 40])
def test_option_2_needs_one_exact_commit(commit: str) -> None:
    scope = {**request(2)["code_scope"], "commit": commit}
    with pytest.raises(ConsentError, match="full commit ID"):
        parse_details(request(2, code_scope=scope))
