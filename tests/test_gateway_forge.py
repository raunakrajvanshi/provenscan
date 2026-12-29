"""Every changed token is taken apart again and compared with the original (09: P3)."""

import hashlib
import hmac
import json
import time
from typing import Any

import jwt
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from hypothesis import given
from hypothesis import strategies as st

from provenscan.gateway.models import Forge
from provenscan.gateway.tokens import (
    MOST_WEAK,
    WEAK_FILE,
    ForgeError,
    OwnKey,
    Token,
    WeakSecrets,
    b64,
    describe,
    forge,
    read_weak_secrets,
)

NOW = int(time.time())
LATER = NOW + 86_400  # longer than any run of all tests, because these are made at its start
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OWN = OwnKey()
MINE = {"sub": "nurse.1", "role": "nurse", "iss": "https://a.test", "aud": "app", "iat": NOW,
        "exp": LATER, "jti": "one"}  # fmt: skip
THEIRS = MINE | {"sub": "admin.1", "role": "admin", "iat": NOW + 9, "exp": LATER + 9, "jti": "two"}
HOST = "http://keyhost:8081"
WEAK = read_weak_secrets()


def public(
    kind: serialization.PublicFormat = serialization.PublicFormat.SubjectPublicKeyInfo,
) -> str:
    return KEY.public_key().public_bytes(serialization.Encoding.PEM, kind).decode()


def rs256(claims: dict[str, Any]) -> str:
    return jwt.encode(claims, KEY, "RS256", headers={"kid": "main"})


def hs(claims: dict[str, Any], secret: str, alg: str = "HS256") -> str:
    return jwt.encode(claims, secret, alg)


def made(kind: Any, token: str = "", other: str = "", **more: Any) -> tuple[Token, Token]:  # noqa: ANN401
    """The original and the changed token, each in its parts."""
    token = token or rs256(MINE)
    how = Forge(kind=kind, **more)
    forged = forge(token, how, other=other or rs256(THEIRS), own_key=OWN, key_host=HOST)
    return Token.read(token), Token.read(forged.text)


def test_a_random_signature_changes_only_the_signature() -> None:
    old, new = made("random-signature")
    assert (new.head, new.body) == (old.head, old.body) and new.signature != old.signature
    assert len(new.signature) == len(old.signature)
    assert made("random-signature")[1].signature != new.signature


@pytest.mark.parametrize("spelling", ["none", "None", "NONE", "nOnE"])
def test_no_signature_changes_the_method_and_keeps_the_final_dot(spelling: Any) -> None:  # noqa: ANN401
    old, new = made("no-signature", spelling=spelling)
    assert new.header == old.header | {"alg": spelling}
    assert new.body == old.body and new.signature == "" and str(new).endswith(".")


@pytest.mark.parametrize(
    "text",
    [public(), public().rstrip("\n"), public(serialization.PublicFormat.PKCS1)],
)
def test_the_public_key_becomes_the_shared_secret(text: str) -> None:
    old, new = made("public-key", key=text)
    assert new.header == old.header | {"alg": "HS256"} and new.body == old.body
    expected = hmac.new(text.encode(), new.signed.encode(), hashlib.sha256).digest()
    assert new.signature == b64(expected)


@pytest.mark.parametrize("key", ["changeme", "", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END"])
def test_only_a_real_public_key_may_be_the_secret(key: str) -> None:
    """Otherwise the tester could guess secrets, and sign whatever it likes."""
    with pytest.raises(ForgeError, match="public key"):
        made("public-key", key=key)


def test_a_token_with_a_shared_secret_has_no_public_key() -> None:
    with pytest.raises(ForgeError, match="public-key method"):
        made("public-key", hs(MINE, "x" * 40), key=public())


def test_an_edited_token_names_the_other_user_and_keeps_the_old_signature() -> None:
    old, new = made("edited")
    assert (new.head, new.signature) == (old.head, old.signature)
    assert new.claims == old.claims | {"sub": "admin.1", "role": "admin"}  # and nothing else


def test_an_edit_needs_two_users() -> None:
    with pytest.raises(ForgeError, match="same user"):
        made("edited", other=rs256(MINE | {"jti": "three", "iat": NOW + 1}))


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
def test_a_weak_secret_signs_a_new_token_for_the_same_user(alg: str) -> None:
    token = hs(MINE, "changeme", alg)
    old, new = made("weak-secret", token, digest=WEAK.digest)
    assert new.head == old.head and new.claims["jti"] != old.claims["jti"]
    assert {**new.claims, "jti": ""} == {**old.claims, "jti": ""}
    options: Any = {"verify_aud": False}
    assert jwt.decode(str(new), "changeme", [alg], options=options)["sub"] == "nurse.1"


def test_a_secret_that_is_not_on_the_list_stays_unknown() -> None:
    token = hs(MINE, "k7Qm-a-long-random-secret-that-nobody-guesses")
    assert (about := describe(token, NOW)) and not about.weak_secret
    with pytest.raises(ForgeError, match="isn't on the list"):
        made("weak-secret", token, digest=WEAK.digest)


def test_the_gateway_uses_only_the_list_that_a_person_approved() -> None:
    with pytest.raises(ForgeError, match="nobody has approved"):
        made("weak-secret", hs(MINE, "changeme"), digest="0" * 64)


HEADERS: list[tuple[Any, set[str]]] = [
    ("nothing", set()), ("jwk", {"jwk"}), ("jku", {"jku"}), ("x5u", {"x5u"}), ("kid", set()),
]  # fmt: skip


@pytest.mark.parametrize(("via", "added"), HEADERS)
def test_our_own_key_signs_and_the_header_points_to_it(via: Any, added: set[str]) -> None:  # noqa: ANN401
    token = rs256(MINE)
    forged = forge(token, Forge(kind="own-key", via=via), own_key=OWN, key_host=HOST)
    old, new = Token.read(token), Token.read(forged.text)
    assert new.body == old.body and set(new.header) - set(old.header) == added
    same = {name: value for name, value in new.header.items() if name not in {*added, "kid"}}
    assert same == {"alg": "RS256", "typ": "JWT"}
    assert (new.header["kid"] == "main") is (via != "kid")
    options: Any = {"verify_aud": False}
    assert jwt.decode(forged.text, OWN.private.public_key(), ["RS256"], options=options) == MINE
    if via == "jwk":
        key: object = jwt.PyJWK.from_dict(new.header["jwk"]).key
        assert isinstance(key, rsa.RSAPublicKey) and "d" not in new.header["jwk"]
        assert key.public_numbers() == OWN.private.public_key().public_numbers()
    if via in ("jku", "x5u"):
        [(path, content)] = forged.publish.items()
        assert new.header[via] == HOST + path
        if via == "jku":
            assert json.loads(content)["keys"][0]["kid"] == "main"
        else:
            shown = x509.load_pem_x509_certificate(content).public_key()
            assert shown == OWN.private.public_key()
        assert b"PRIVATE" not in content
    else:
        assert not forged.publish


@pytest.mark.parametrize("via", ["jku", "x5u"])
def test_an_address_of_a_key_needs_our_own_host(via: Any) -> None:  # noqa: ANN401
    with pytest.raises(ForgeError, match="no key host"):
        forge(rs256(MINE), Forge(kind="own-key", via=via), own_key=OWN)


@pytest.mark.parametrize("text", ["", "abc", "a.b", "a.b.c", "W10.W10.x", "eyJ9.e30.x", "." * 9])
def test_other_text_is_not_a_token(text: str) -> None:
    assert describe(text, NOW) is None
    with pytest.raises(ForgeError, match="isn't a JSON Web Token"):
        forge(text, Forge(kind="random-signature"))


@given(st.text(max_size=60))
def test_strange_text_never_causes_a_fault(text: str) -> None:
    describe(text, NOW)


def test_the_tester_learns_names_and_not_contents() -> None:
    about = describe(rs256(MINE), NOW)
    assert about and (about.alg, about.key_id) == ("RS256", "main")
    assert (about.issuer, about.audience) == ("https://a.test", ("app",))
    assert about.lasts == LATER - NOW
    assert set(about.claims) == set(MINE)
    shown = about.model_dump_json()
    assert "nurse" not in shown and rs256(MINE).split(".")[2] not in shown


def test_a_token_without_an_issue_time_counts_from_now() -> None:
    about = describe(rs256({"sub": "x", "exp": NOW + 90}), NOW + 30)
    assert about and about.lasts == 60
    forever = describe(rs256({"sub": "x", "exp": "soon"}), NOW)
    assert forever and forever.lasts is None


def test_the_list_has_at_most_ten_thousand_secrets() -> None:
    assert len(WEAK.all()) == len(set(WEAK.all())) <= MOST_WEAK
    assert {"secret", "changeme", "password", "Password123"} <= set(WEAK.all())
    raw = yaml.safe_load(WEAK_FILE.read_text())
    raw["words"] = [f"word{n}" for n in range(MOST_WEAK)]
    with pytest.raises(ValueError, match="more than 10000"):
        WeakSecrets.model_validate(raw)
