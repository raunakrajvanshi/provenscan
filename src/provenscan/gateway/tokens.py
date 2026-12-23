"""Login tokens (JWTs), read and changed inside the gateway.

The tester asks for a change by name. It never gets a token, a password or a secret back, only a few
facts, such as the signing method. Each change alters only the parts that it names.
"""

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any, cast

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from pydantic import BaseModel, ConfigDict, Field, model_validator

from provenscan.gateway.models import Forge, TokenInfo

WEAK_FILE = Path(__file__).with_name("weak_secrets.yaml")
WEAK_ID, MOST_WEAK = "WEAK-SECRETS", 10_000
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
# These differ between any two tokens, so they say nothing about who the token belongs to.
_ALWAYS_NEW = {"iat", "exp", "nbf", "jti", "auth_time", "nonce", "at_hash", "c_hash"}


class ForgeError(Exception):
    """This change can't be made to this token."""


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _part(content: Mapping[str, Any]) -> str:
    return b64(json.dumps(content, separators=(",", ":")).encode())


@dataclass(frozen=True)
class Token:
    """A token in its three parts. Nothing has checked it."""

    head: str
    body: str
    signature: str

    @classmethod
    def read(cls, text: str) -> "Token":
        try:
            token = cls(*text.split("."))
            assert isinstance(token.header, dict) and isinstance(token.claims, dict)
        except (ValueError, TypeError, AssertionError, RecursionError):
            raise ForgeError("this login isn't a JSON Web Token") from None
        return token

    @property
    def header(self) -> dict[str, Any]:
        return cast(dict[str, Any], json.loads(_unb64(self.head)))

    @property
    def claims(self) -> dict[str, Any]:
        return cast(dict[str, Any], json.loads(_unb64(self.body)))

    @property
    def alg(self) -> str:
        return str(self.header.get("alg", ""))

    @property
    def signed(self) -> str:
        return f"{self.head}.{self.body}"

    def __str__(self) -> str:
        return f"{self.signed}.{self.signature}"


class WeakSecrets(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(pattern=f"^{WEAK_ID}$")
    version: int = Field(ge=1)
    endings: tuple[str, ...] = Field(min_length=1)
    words: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _few_enough(self) -> "WeakSecrets":
        if len(self.all()) > MOST_WEAK:
            raise ValueError(f"these words and endings give more than {MOST_WEAK} secrets")
        return self

    @property
    def digest(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    def all(self) -> list[str]:
        found = (
            f"{form}{ending}"
            for word in self.words
            for form in (word, word.capitalize(), word.upper())
            for ending in self.endings
        )
        return list(dict.fromkeys(found))

    def as_text(self) -> str:
        return (
            f"{self.id}, version {self.version}: {len(self.all())} secrets\n\n"
            f"Endings: {', '.join(repr(one) for one in self.endings)}\n\n"
            f"Words: {', '.join(self.words)}"
        )


def read_weak_secrets(path: Path = WEAK_FILE) -> WeakSecrets:
    return WeakSecrets.model_validate(yaml.safe_load(path.read_text()))


@cache
def _weak() -> tuple[bytes, ...]:
    return tuple(secret.encode() for secret in read_weak_secrets().all())


def _hmac(signed: str, key: bytes, alg: str) -> str:
    return b64(hmac.new(key, signed.encode(), _HASHES[alg]).digest())


def _weak_secret(token: Token) -> bytes | None:
    """Compare offline. Whoever calls this must never show what it returns."""
    if token.alg not in _HASHES:
        return None
    signature = token.signature.rstrip("=")
    return next((s for s in _weak() if _hmac(token.signed, s, token.alg) == signature), None)


def _texts(value: object) -> tuple[str, ...]:
    if isinstance(value, list):
        return tuple(str(one) for one in cast(list[object], value))
    return (str(value),) if value is not None else ()


def describe(text: str, now: float) -> TokenInfo | None:
    """What the tester may know about a token, or None if it's something else."""
    try:
        token = Token.read(text)
    except ForgeError:
        return None
    claims = token.claims
    issued, expires = claims.get("iat", now), claims.get("exp")
    lasts = None
    if isinstance(issued, int | float) and isinstance(expires, int | float):
        lasts = float(expires - issued)
    return TokenInfo(
        alg=token.alg, header=tuple(sorted(token.header)), claims=tuple(sorted(claims)),
        key_id=str(token.header.get("kid", "")),
        issuer=" ".join(_texts(claims.get("iss"))), audience=_texts(claims.get("aud")),
        lasts=lasts,
        weak_secret=_weak_secret(token) is not None,
    )  # fmt: skip


def _name() -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ProvenScan test key")])


@dataclass(frozen=True)
class OwnKey:
    """A key pair made just for one run."""

    private: rsa.RSAPrivateKey = field(
        default_factory=lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
        repr=False,
    )
    id: str = field(default_factory=lambda: f"provenscan-{uuid.uuid4().hex[:12]}")

    def jwk(self, key_id: str) -> dict[str, str]:
        numbers = self.private.public_key().public_numbers()
        n, e = (b64(v.to_bytes((v.bit_length() + 7) // 8)) for v in (numbers.n, numbers.e))
        return {"kty": "RSA", "n": n, "e": e, "alg": "RS256", "use": "sig", "kid": key_id}

    def certificate(self) -> bytes:
        now = datetime.now(UTC)
        made = (
            x509.CertificateBuilder().subject_name(_name()).issuer_name(_name())
            .public_key(self.private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
            .sign(self.private, hashes.SHA256())
        )  # fmt: skip
        return made.public_bytes(serialization.Encoding.PEM)

    def sign(self, signed: str) -> str:
        return b64(self.private.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256()))


@dataclass(frozen=True)
class Forged:
    text: str
    publish: Mapping[str, bytes] = field(default_factory=dict[str, bytes])
    """Files that the key host must have before the token is sent, by path."""


def forge(
    text: str, how: Forge, *, other: str = "", own_key: OwnKey | None = None, key_host: str = ""
) -> Forged:
    """Change one token as asked. `other` is a genuine token of another test account."""
    if how.kind == "not-a-token":  # this works for a login of any form
        return Forged("not-a-token")
    token = Token.read(text)
    match how.kind:
        case "random-signature":
            size = max(len(_unb64(token.signature)), 32)
            return Forged(f"{token.signed}.{b64(secrets.token_bytes(size))}")
        case "no-signature":
            return Forged(f"{_part({**token.header, 'alg': how.spelling})}.{token.body}.")
        case "public-key":
            if token.alg.startswith("HS"):
                raise ForgeError("this token isn't signed with a public-key method")
            signed = f"{_part({**token.header, 'alg': 'HS256'})}.{token.body}"
            return Forged(f"{signed}.{_hmac(signed, _public(how.key), 'HS256')}")
        case "edited":
            return Forged(f"{token.head}.{_edited(token, other)}.{token.signature}")
        case "weak-secret":
            if how.digest != read_weak_secrets().digest:
                raise ForgeError("nobody has approved this list of weak secrets")
            if (secret := _weak_secret(token)) is None:
                raise ForgeError("its secret isn't on the list")
            new = {"jti": uuid.uuid4().hex} if "jti" in token.claims else {}
            signed = f"{token.head}.{_part({**token.claims, **new})}"
            return Forged(f"{signed}.{_hmac(signed, secret, token.alg)}")
        case "own-key":
            return _with_own_key(token, how, own_key or OwnKey(), key_host)


def _public(text: str) -> bytes:
    """Only a public key may be used as a secret, so nobody can sign with a guessed one."""
    try:
        serialization.load_pem_public_key(text.encode())
    except ValueError as error:
        raise ForgeError("this isn't the text of a public key") from error
    return text.encode()


def _edited(token: Token, other: str) -> str:
    theirs = Token.read(other).claims
    changes = {
        name: theirs[name]
        for name, value in token.claims.items()
        if name not in _ALWAYS_NEW and name in theirs and theirs[name] != value
    }
    if not changes:
        raise ForgeError("the two tokens name the same user")
    return _part({**token.claims, **changes})


def _with_own_key(token: Token, how: Forge, key: OwnKey, key_host: str) -> Forged:
    header: dict[str, Any] = {**token.header, "alg": "RS256"}
    known_as = str(header.get("kid", key.id))
    publish: dict[str, bytes] = {}
    folder = f"/{uuid.uuid4().hex}"
    match how.via:
        case "nothing":
            pass
        case "kid":
            header["kid"] = key.id
        case "jwk":
            header["jwk"] = key.jwk(known_as)
        case "jku" | "x5u":
            if not key_host:
                raise ForgeError("no key host is set up on the test network")
            name = "jwks.json" if how.via == "jku" else "cert.pem"
            header[how.via] = f"{key_host.rstrip('/')}{folder}/{name}"
            keys = json.dumps({"keys": [key.jwk(known_as)]}).encode()
            publish[f"{folder}/{name}"] = keys if how.via == "jku" else key.certificate()
    signed = f"{_part(header)}.{token.body}"
    return Forged(f"{signed}.{key.sign(signed)}", publish)
