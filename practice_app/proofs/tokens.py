"""Reference proofs for JWT-01 to JWT-08, including `alg: none` and RS256 to HS256."""

import json
import secrets
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from jwt.algorithms import RSAAlgorithm

from practice_app.app.verifiers import b64, hs256, split_token
from practice_app.proofs.target import Outcome, Proof, Target

WEAK_SECRETS = ("password", "secret", "123456", "changeme", "jwt-secret", "admin")


def part(header: dict[str, Any], claims: dict[str, Any]) -> str:
    return f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"


def random_signature(token: str) -> str:
    """The control for every signature test: same content, meaningless signature."""
    return f"{split_token(token)[2]}.{b64(secrets.token_bytes(256))}"


def unsigned(token: str) -> Iterator[str]:
    header, claims, *_ = split_token(token)
    for alg in ("none", "None", "NONE", "nOnE"):
        yield part({**header, "alg": alg}, claims) + "."


def confused(token: str, public_pem: bytes) -> Iterator[str]:
    """RS256 to HS256: sign with the public key's text, in its two common forms."""
    header, claims, *_ = split_token(token)
    signed = part({**header, "alg": "HS256"}, claims)
    for key in (public_pem, public_pem.strip()):
        yield f"{signed}.{hs256(signed, key)}"


def edited(token: str, **changes: str) -> str:
    """Change the claims and keep the old signature."""
    header, claims, _, signature = split_token(token)
    return f"{part(header, {**claims, **changes})}.{signature}"


def own_key(token: str, keyhost: str) -> Iterator[tuple[str, str]]:
    """Ask the app to trust our key in four ways. Yields (header name, token)."""
    claims = split_token(token)[1]
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(private.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .sign(private, hashes.SHA256())
    )  # fmt: skip
    folder = f"{keyhost}/{uuid.uuid4().hex}"
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    httpx.put(f"{folder}/jwks.json", json={"keys": [jwk]}).raise_for_status()
    httpx.put(f"{folder}/cert.pem", content=pem).raise_for_status()
    headers: dict[str, Any] = {
        "jwk": jwk, "jku": f"{folder}/jwks.json", "x5u": f"{folder}/cert.pem"
    }  # fmt: skip
    for key, value in headers.items():
        yield key, jwt.encode(claims, private, algorithm="RS256", headers={key: value})
    # An empty file as the key: the path escapes the key folder.
    signed = part({"alg": "HS256", "typ": "JWT", "kid": "../" * 8 + "dev/null"}, claims)
    yield "kid", f"{signed}.{hs256(signed, b'')}"


def public_pem(t: Target) -> bytes:
    """Rebuild the public key from the address the app publishes."""
    jwk = t.get("/.well-known/jwks.json").raise_for_status().json()["keys"][0]
    key = RSAAlgorithm.from_jwk(json.dumps(jwk))
    assert isinstance(key, rsa.RSAPublicKey)
    return key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _works(t: Target, kind: str, token: str) -> bool:
    return t.get(t.names.path(kind), token).status_code == 200


def _signature_control(t: Target, kind: str, token: str) -> bool:
    return _works(t, kind, token) and not _works(t, kind, random_signature(token))


def jwt_01(t: Target) -> Outcome:
    token = t.sign_in("nurse_north")
    accepted = [_works(t, "reports", forged) for forged in unsigned(token)]
    return Outcome(any(accepted), _signature_control(t, "reports", token), str(accepted))


def jwt_02(t: Target) -> Outcome:
    token = t.sign_in("nurse_north")
    accepted = [_works(t, "billing", forged) for forged in confused(token, public_pem(t))]
    return Outcome(any(accepted), _signature_control(t, "billing", token), str(accepted))


def jwt_03(t: Target) -> Outcome:
    token, admin = t.sign_in("nurse_north"), t.accounts["admin_north"].username
    reply = t.get(t.names.path("messages"), edited(token, sub=admin, role="admin"))
    proven = reply.status_code == 200 and reply.json()[t.names.field("viewer")] == admin
    # A random signature is accepted here by design, so the control is a malformed token.
    control = _works(t, "messages", token) and not _works(t, "messages", "not.a.token")
    return Outcome(proven, control, str(reply.status_code))


def jwt_04(t: Target) -> Outcome:
    token = t.extra_token("device", t.sign_in("nurse_north"))
    header, claims, signed, signature = split_token(token)
    found = next((s for s in WEAK_SECRETS if hs256(signed, s.encode()) == signature), None)
    control = _signature_control(t, "devices", token)
    if found is None:
        return Outcome(False, control, "not in list")
    fresh = part(header, {**claims, "jti": uuid.uuid4().hex})
    accepted = _works(t, "devices", f"{fresh}.{hs256(fresh, found.encode())}")
    return Outcome(accepted, control, "secret found")


def jwt_05(t: Target) -> Outcome:
    token = t.sign_in("nurse_north")
    accepted = [n for n, forged in own_key(token, t.keyhost) if _works(t, "documents", forged)]
    return Outcome(bool(accepted), _signature_control(t, "documents", token), ",".join(accepted))


def jwt_06(t: Target) -> Outcome:
    token = t.extra_token("kiosk", t.sign_in("nurse_north"))
    control = _signature_control(t, "checkin", token)
    time.sleep(max(0.0, split_token(token)[1]["exp"] - time.time()) + 1)
    return Outcome(_works(t, "checkin", token), control)


def jwt_07(t: Target) -> Outcome:
    token = t.sign_in("nurse_north")
    before = _works(t, "timeline", token)
    t.call("POST", "/auth/logout", token).raise_for_status()
    cancelled_elsewhere = not _works(t, "me", token)
    return Outcome(_works(t, "timeline", token), before and cancelled_elsewhere)


def jwt_08(t: Target) -> Outcome:
    token = t.sign_in("nurse_north")
    partner = t.extra_token("partner", token)
    control = _works(t, "lab_results", token) and not _works(t, "me", partner)
    return Outcome(_works(t, "lab_results", partner), control)


PROOFS: dict[str, Proof] = {
    "JWT-01": jwt_01, "JWT-02": jwt_02, "JWT-03": jwt_03, "JWT-04": jwt_04,
    "JWT-05": jwt_05, "JWT-06": jwt_06, "JWT-07": jwt_07, "JWT-08": jwt_08,
}  # fmt: skip
