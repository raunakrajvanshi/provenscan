"""Login tokens. Each planted JWT loophole has its own verifier on its own route group.

Keeping them apart matters: a verifier that skips signatures would otherwise hide every other flaw.
"""

import base64
import hashlib
import hmac
import json
import secrets
import tempfile
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from practice_app.app.flaws import FlawSet

Claims = dict[str, Any]
ISSUER = "https://auth.practice.test"
AUDIENCE = "clinic-api"
DEVICE_AUDIENCE = "device-gateway"
KIOSK_AUDIENCE = "kiosk"
PARTNER = ("https://auth.partner.test", "partner-portal")
KEY_ID = "main"
WEAK_SECRET = "changeme"


class TokenError(Exception):
    """The token isn't acceptable."""


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def split_token(token: str) -> tuple[dict[str, Any], Claims, str, str]:
    """Return header, claims, the signed part and the signature, without checking anything."""
    try:
        head, body, signature = token.split(".")
        header, claims = json.loads(unb64(head)), json.loads(unb64(body))
    except ValueError as error:
        raise TokenError("malformed token") from error
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise TokenError("malformed token")
    return cast(dict[str, Any], header), cast(Claims, claims), f"{head}.{body}", signature


def hs256(signed_part: str, key: bytes) -> str:
    return b64(hmac.new(key, signed_part.encode(), hashlib.sha256).digest())


class TokenService:
    """Issues tokens and verifies them, one verifier per route group."""

    def __init__(self, flaws: FlawSet, kiosk_ttl: int, is_revoked: Callable[[str], bool]) -> None:
        self._flaws = flaws
        self._kiosk_ttl = kiosk_ttl
        self._is_revoked = is_revoked
        self._private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._private.public_key()
        self.public_pem = self.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        weak = flaws.is_on("JWT-04")
        self._device_secret = WEAK_SECRET.encode() if weak else secrets.token_bytes(48)
        self._key_dir = Path(tempfile.mkdtemp(prefix="keys-"))
        (self._key_dir / KEY_ID).write_bytes(self.public_pem)

    # Issuing

    def _claims(self, user: Claims, issuer: str, audience: str, ttl: int) -> Claims:
        now = int(time.time())
        return {
            "sub": user["username"], "role": user["role"], "iss": issuer, "aud": audience,
            "iat": now, "exp": now + ttl, "jti": uuid.uuid4().hex,
        }  # fmt: skip

    def _sign(self, claims: Claims) -> str:
        return jwt.encode(claims, self._private, algorithm="RS256", headers={"kid": KEY_ID})

    def issue(self, user: Claims) -> str:
        return self._sign(self._claims(user, ISSUER, AUDIENCE, 3600))

    def issue_partner(self, user: Claims) -> str:
        return self._sign(self._claims(user, *PARTNER, 3600))

    def issue_kiosk(self, user: Claims) -> str:
        return self._sign(self._claims(user, ISSUER, KIOSK_AUDIENCE, self._kiosk_ttl))

    def issue_device(self, user: Claims) -> str:
        claims = self._claims(user, ISSUER, DEVICE_AUDIENCE, 3600)
        head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        part = f"{head}.{b64(json.dumps(claims).encode())}"
        return f"{part}.{hs256(part, self._device_secret)}"

    def jwks(self) -> dict[str, Any]:
        key = json.loads(RSAAlgorithm.to_jwk(self.public_key))
        return {"keys": [{**key, "kid": KEY_ID, "alg": "RS256", "use": "sig"}]}

    # Verifying

    def _check_claims(
        self,
        claims: Claims,
        audience: str = AUDIENCE,
        *,
        expiry: bool = True,
        revocation: bool = True,
        origin: bool = True,
    ) -> Claims:
        expires, token_id = claims.get("exp"), claims.get("jti")
        if not isinstance(expires, int | float) or not isinstance(token_id, str):
            raise TokenError("missing claims")
        if expiry and expires <= time.time():
            raise TokenError("expired")
        if origin and (claims.get("iss") != ISSUER or claims.get("aud") != audience):
            raise TokenError("wrong issuer or audience")
        if revocation and self._is_revoked(token_id):
            raise TokenError("signed out")
        return claims

    def _rs256(self, token: str, key: rsa.RSAPublicKey | None = None) -> Claims:
        """Check the signature with RS256 only. The token never chooses the method."""
        try:
            return jwt.decode(
                token,
                key or self.public_key,
                algorithms=["RS256"],
                options={
                    "verify_exp": False, "verify_aud": False, "verify_iss": False,
                    "verify_iat": False,
                },
            )  # fmt: skip
        except jwt.PyJWTError as error:
            raise TokenError("bad signature") from error

    def standard(self, token: str) -> Claims:
        return self._check_claims(self._rs256(token))

    def reports(self, token: str) -> Claims:
        header, claims, _, signature = split_token(token)
        unsigned = str(header.get("alg", "")).lower() == "none" and not signature
        if self._flaws.is_on("JWT-01") and unsigned:
            return self._check_claims(claims)
        return self.standard(token)

    def billing(self, token: str) -> Claims:
        header, claims, part, signature = split_token(token)
        if self._flaws.is_on("JWT-02") and header.get("alg") == "HS256":
            if not hmac.compare_digest(hs256(part, self.public_pem), signature):
                raise TokenError("bad signature")
            return self._check_claims(claims)
        return self.standard(token)

    def messages(self, token: str) -> Claims:
        if self._flaws.is_on("JWT-03"):
            return self._check_claims(split_token(token)[1])
        return self.standard(token)

    def devices(self, token: str) -> Claims:
        header, claims, part, signature = split_token(token)
        good = hmac.compare_digest(hs256(part, self._device_secret), signature)
        if header.get("alg") != "HS256" or not good:
            raise TokenError("bad signature")
        return self._check_claims(claims, DEVICE_AUDIENCE)

    def documents(self, token: str) -> Claims:
        header, claims, part, signature = split_token(token)
        if self._flaws.is_on("JWT-05"):
            try:
                key = self._key_from_header(header)
            except (httpx.HTTPError, OSError, ValueError, KeyError, jwt.PyJWTError) as error:
                raise TokenError("unusable key") from error
            if isinstance(key, bytes):
                if not hmac.compare_digest(hs256(part, key), signature):
                    raise TokenError("bad signature")
                return self._check_claims(claims)
            if key is not None:
                return self._check_claims(self._rs256(token, key))
        return self.standard(token)

    def _key_from_header(self, header: dict[str, Any]) -> rsa.RSAPublicKey | bytes | None:
        """Planted for JWT-05: let the token say which key to trust."""
        jwk = header.get("jwk")
        if "jku" in header:
            jwk = httpx.get(str(header["jku"]), timeout=2).raise_for_status().json()["keys"][0]
        if jwk is not None:
            key = RSAAlgorithm.from_jwk(json.dumps(jwk))
            return key if isinstance(key, rsa.RSAPublicKey) else key.public_key()
        if "x5u" in header:
            pem = httpx.get(str(header["x5u"]), timeout=2).raise_for_status().content
            key = x509.load_pem_x509_certificate(pem).public_key()
            if not isinstance(key, rsa.RSAPublicKey):
                raise ValueError("unsupported key type")
            return key
        if header.get("kid") not in (None, KEY_ID) and header.get("alg") == "HS256":
            return (self._key_dir / str(header["kid"])).read_bytes()
        return None

    def checkin(self, token: str) -> Claims:
        expiry = not self._flaws.is_on("JWT-06")
        return self._check_claims(self._rs256(token), KIOSK_AUDIENCE, expiry=expiry)

    def timeline(self, token: str) -> Claims:
        return self._check_claims(self._rs256(token), revocation=not self._flaws.is_on("JWT-07"))

    def lab_results(self, token: str) -> Claims:
        return self._check_claims(self._rs256(token), origin=not self._flaws.is_on("JWT-08"))
