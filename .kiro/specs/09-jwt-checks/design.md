# Design: JWT checks

## Overview
The AI decides which cases apply and explains the results. Code creates every altered token and runs the control tests in a fixed order.

## Check table
| ID | Change made | Proof | Severity |
|---|---|---|---|
| JWT-01 | `alg` set to none, signature removed | Accepted, while the random signature is rejected | Critical |
| JWT-02 | RS256 changed to HS256, signed with the public key | Accepted, while the random signature is rejected | Critical |
| JWT-03 | Role or user edited, old signature kept | Edited identity is accepted | Critical |
| JWT-04 | Weak HS256 secret found offline | A newly signed token is accepted | Critical |
| JWT-05 | Header points to our own test key | Token signed by that key is accepted | Critical |
| JWT-06 | Token used after `exp` | Accepted after expiry plus allowed clock difference | Medium |
| JWT-07 | Token used after sign-out | Still accepted | Medium |
| JWT-08 | Token for another issuer or audience | Accepted | High |

Severities are starting values that a reviewer can change.

## Decision order
```
original token works? ──no──> inconclusive
        │ yes
random signature rejected? ──no──> report JWT-03 (signature not checked); skip 01, 02, 04, 05
        │ yes
run JWT-01, 02, 04, 05, then 06, 07, 08
```

## RS256 to HS256 detail
1. Get the public key from the approved key address (JWKS), the project documents or the owner.
2. Try the common text forms of the same key, because apps load keys differently. For example, with and without a final line break.
3. Change only the `alg` header, sign with HMAC-SHA256 using the key text, and send to one read-only route.
4. Repeat once and save both the accepted reply and the rejected control.

Many token libraries refuse to sign with a public key as an HMAC secret. The forge therefore uses Python's `hmac` module directly.

## Components and interfaces
```python
def forge(
    token_ref: TokenRef, kind: ForgeKind, **opts
) -> TokenRef: ...  # returns a reference, not the token
def check_weak_secret(token_ref: TokenRef, wordlist: Path) -> WeakSecretResult: ...
def signature_control(route: Route, token_ref: TokenRef) -> ControlResult: ...
```

## Data models
`TokenRef` holds an ID, account alias, algorithm and claim names. Full tokens stay in a run-scoped store that is wiped at the end.

## Correctness properties
- **P1:** JWT-01, 02, 04 and 05 are never reported if the random signature was accepted. Validates: 4.2
- **P2:** No full token or discovered secret appears in traces, logs or reports. Validates: 2.3, 4.4
- **P3:** Each forge changes only the parts named in its description. Validates: 1.1, 1.2, 1.3

## Error handling
If the public key isn't available, JWT-02 is "not applicable" with evidence. If a token expires during a test, sign in again and restart that case.

## Testing strategy
Unit tests decode every altered token and compare it with the original. Each planted verifier in the practice app must trigger only its own entry. Repaired verifiers must trigger none.
