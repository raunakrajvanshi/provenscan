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

## Who does what
The gateway already has the tokens, so it also changes them. A check asks for a change by name and gets the product's reply. Neither the AI nor the check can get a token out.

```python
# gateway/models.py: added to a request that names a session
class Forge:
    kind, spelling, key, identity, digest, via  # what to change


keep_token: bool  # keep a new token from the reply


class TokenInfo:
    alg, header, claims, key_id, issuer, audience, lasts, weak_secret  # facts


# gateway/tokens.py
def describe(text, now) -> TokenInfo | None: ...
def forge(text, how, *, other, own_key, key_host) -> Forged: ...


# checks/jwt/run.py
class JwtChecker:
    sections(entry), carry_out(case_id, hints)


class Known:
    logins, pages, closed  # shared by all eight tests of a run
```

- **Changed tokens are only sent with GET or HEAD.** So no test can change data with one.
- **A public key is the only text that may be used as a secret.** Otherwise a tester could guess secrets.
- Tokens are held per run in memory, and wiped at the first request after the run has ended.

## Decisions
- **Cases are pages, not tokens.** Real products often check tokens in more than one place. Every page that can be read without an ID or a required search value is a case. The others are listed as skipped.
- **The controls run once for each page** and are shared by all tests, because a run has 2,000 requests for all 23 tests.
- **Accepted means the same page twice.** Some products answer every bad token with status 200 and a message. If the page itself has changed, the original token is tried again before judging.
- **If a random signature is accepted,** every test that meets this page reports JWT-03 for it, so it isn't lost if JWT-03 itself couldn't run.
- **JWT-02's public key** comes from the documented key list, `/.well-known/jwks.json` or the API document. A key that only the owner has can be added to the API document.
- **JWT-04:** the approval covers the exact list. The check names the approved list by its fingerprint, and the gateway refuses if its own list is another one.
- **JWT-05:** a file for `jku` or `x5u` has a new random address each time, so a product can't have it stored already.
- **JWT-06:** how long a token lasts is taken from its own two times, so a difference between our clock and the product's doesn't matter. It waits at most 4 minutes, once for all pages.
- **JWT-07:** one new session opens all pages of an account, then signs out once. That needs one approval and not one for each page. After 5 seconds the pages are tried again.
- **Design risk:** the AI quotes the documents, and code checks that the words are there. The finding stays, with a mark for the reviewer.
- **JWT-08** uses only genuine tokens of the same test account. An issuer or audience that is missing on both sides says nothing.

## Correctness properties
- **P1:** JWT-01, 02, 04 and 05 are never reported if the random signature was accepted. Validates: 4.2
- **P2:** No full token or discovered secret appears in traces, logs or reports. Validates: 2.3, 4.4
- **P3:** Each forge changes only the parts named in its description. Validates: 1.1, 1.2, 1.3

## Error handling
If the public key isn't available, JWT-02 has no cases. The AI can then end it as "not applicable" with evidence, and without an AI it counts as not completed. If a token expires during a test, a new one is fetched and that step starts again. After 3 tries, the result is inconclusive.

## Testing strategy
Unit tests decode every altered token and compare it with the original. Each planted verifier in the practice app must trigger only its own entry. Repaired verifiers must trigger none.
