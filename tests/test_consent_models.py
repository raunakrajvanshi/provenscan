from datetime import timedelta
from typing import Any

import pytest

from provenscan.consent.models import ConsentError, parse_details
from tests.consent_samples import START, request


@pytest.mark.parametrize("option", [1, 2])
def test_complete_requests_are_accepted(option: int) -> None:
    details = parse_details(request(option))
    assert details.project == "Clinic booking app"
    assert (details.code_scope is not None) == (option == 2)
    assert details.keep_details_days == 30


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
        ({"keep_details_days": 0}, "keep_details_days"),
        ({"keep_details_days": 366}, "keep_details_days"),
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


def _target(**changes: Any) -> dict[str, Any]:  # noqa: ANN401
    return {"targets": [{**request()["targets"][0], **changes}]}


def test_live_systems_are_rejected() -> None:
    with pytest.raises(ConsentError, match="live systems can't be tested"):
        parse_details(request(**_target(environment="live")))


@pytest.mark.parametrize(
    "changes",
    [
        {"host": "*.example.test"},
        {"host": "user@app"},
        {"host": "App"},
        {"host": ""},
        {"path_prefix": "/a/../b"},
        {"path_prefix": "/*"},
        {"path_prefix": "api"},
        {"path_prefix": "/%2e%2e"},
        {"port": 0},
    ],
)
def test_targets_must_be_exact(changes: dict[str, Any]) -> None:
    with pytest.raises(ConsentError):
        parse_details(request(**_target(**changes)))


@pytest.mark.parametrize(
    ("days", "limit", "accepted"),
    [(30, 30, True), (31, 30, False), (31, 90, False), (7, 7, True), (8, 7, False), (0, 30, False)],
)
def test_permission_length(days: int, limit: int, accepted: bool) -> None:
    data = request(ends_at=START + timedelta(days=days))
    if accepted:
        parse_details(data, limit)
    else:
        with pytest.raises(ConsentError):
            parse_details(data, limit)


@pytest.mark.parametrize("item", ["health", "/a/../b", "/a*", "http://app/health", "/a//b", ""])
def test_off_limits_must_be_paths_the_gateway_can_enforce(item: str) -> None:
    with pytest.raises(ConsentError, match="off_limits"):
        parse_details(request(off_limits=[item]))
