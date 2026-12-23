"""The product's public signing keys, in the text forms that a product may load them in."""

import json
import re
from collections.abc import Iterable
from typing import Any, cast

import jwt
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from provenscan.checks.shared import as_dict

MOST_KEYS = 3
_PEM = re.compile(
    r"-----BEGIN (RSA )?PUBLIC KEY-----[A-Za-z0-9+/=\s]{40,5000}-----END (RSA )?PUBLIC KEY-----"
)
_Public = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey


def _strings(value: object) -> Iterable[str]:
    if isinstance(value, dict):
        for one in cast(dict[str, object], value).values():
            yield from _strings(one)
    elif isinstance(value, list):
        for one in cast(list[object], value):
            yield from _strings(one)
    elif isinstance(value, str):
        yield value


def from_documents(document: dict[str, Any]) -> list[_Public]:
    """Public keys that the owner's documents show as text."""
    found: list[_Public] = []
    for text in _strings(document):
        for match in _PEM.finditer(text):
            try:
                key = serialization.load_pem_public_key(match[0].encode())
            except (ValueError, UnsupportedAlgorithm):
                continue
            if isinstance(key, _Public):
                found.append(key)
    return found


def from_jwks(body: str, key_id: str = "") -> list[_Public]:
    """Public keys of a key list. If one has the token's own key ID, only that one matters."""
    try:
        whole = as_dict(json.loads(body))
        # Some products wrap everything that they send, as in {"data": {...}}.
        lists = [part["keys"] for part in (whole, *map(as_dict, whole.values())) if "keys" in part]
        listed = [as_dict(one) for one in lists[0]] if lists else []
    except (ValueError, TypeError, RecursionError):
        return []
    named = [one for one in listed if key_id and one.get("kid") == key_id]
    found: list[_Public] = []
    for one in named or listed:
        try:
            key: object = jwt.PyJWK.from_dict(one).key
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            continue
        if isinstance(key, _Public):
            found.append(key)
    return found


def forms(key: _Public) -> list[tuple[str, str]]:
    """Products load the same key differently, so try its common texts, each with a name."""
    kinds = [("the usual PEM text", serialization.PublicFormat.SubjectPublicKeyInfo)]
    if isinstance(key, rsa.RSAPublicKey):
        kinds.append(("the older RSA text", serialization.PublicFormat.PKCS1))
    made: list[tuple[str, str]] = []
    for name, kind in kinds:
        text = key.public_bytes(serialization.Encoding.PEM, kind).decode()
        made += [(name, text), (f"{name} without the last line break", text.rstrip("\n"))]
    return made
