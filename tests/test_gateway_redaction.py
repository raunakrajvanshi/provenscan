"""The secret remover reads whatever a product sends, so it must be quick and miss nothing."""

import time

import pytest

from provenscan.gateway.redaction import GONE, Redactor

LONG = {
    "letters": "a" * 500_000,
    "names of secrets": "token" * 100_000,
    "names in quotes": '"token' * 80_000,
    "a value that never ends": '{"token":"' * 50_000,
    "half email addresses": "a@" * 250_000,
    "a very long name": "a." * 250_000,
    "half phone numbers": "1- " * 160_000,
}


@pytest.mark.parametrize("name", LONG)
def test_no_reply_can_keep_the_gateway_busy(name: str) -> None:
    """The time once grew with the square of the length, so half a million letters took hours."""
    start = time.process_time()
    Redactor().secrets(LONG[name])
    Redactor().everything(LONG[name], 1000)
    assert time.process_time() - start < 5


@pytest.mark.parametrize(
    ("text", "cleaned"),
    [
        ("my-api_key-2=abc&x=1", f"my-api_key-2={GONE}&x=1"),
        ("a=1;session=abc", f"a=1;session={GONE}"),
        ('{"old password hint": "a \\" b", "x": "y"}',
         f'{{"old password hint": "{GONE}", "x": "y"}}'),
        ("token==abc", f"token={GONE}"),
        ("=token and pass", "=token and pass"),
    ],
)  # fmt: skip
def test_secrets_are_found_by_their_names(text: str, cleaned: str) -> None:
    assert Redactor().secrets(text) == cleaned


def test_personal_data_side_by_side_is_all_removed() -> None:
    text = "a@b.example+c@d.example 2024-01-02+e@f.example +49 30 1234567.g@h.example"
    assert Redactor().everything(text) == f"{GONE}{GONE} {GONE} {GONE}{GONE}"


def test_the_log_gets_only_the_beginning_and_says_so() -> None:
    assert Redactor().everything("x " * 150, 300) == "x " * 150
    assert Redactor().everything("x " * 151, 300) == "x " * 150 + "..."
    # Here nearly everything is removed, and nobody looked at the rest.
    assert Redactor().everything("5" * 4000, 300) == f"{GONE}..."
