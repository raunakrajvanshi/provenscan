# Token checks (JWT)

Finds login tokens that can be forged, changed or used when they shouldn't work any more. It covers `alg: none`, the switch from RS256 to HS256, and edited tokens by name.

```
pages that need a token ─> controls ─> changed token ─> replies ─> verdict
        code                 code     made in the gateway  twice     code
```

Nobody outside the gateway sees a token: not the AI, not these checks, and not the logs. A check asks for a change by name, such as "no signature", and gets back only the product's reply.

## First the controls
Every page that can be opened without an ID or a search value is looked at once, for all eight tests:

1. Which token opens it? The sign-in token is tried first, then tokens that the product gives for other uses, such as devices.
2. Is it the same page twice? Values that always change, such as a time, are ignored from then on.
3. Is text that isn't a token refused? If not, anyone can open the page, and it shows nothing.
4. Is a random signature refused? If not, the signature isn't checked. **That is JWT-03, and none of JWT-01, 02, 04 or 05 is reported for this page.**

## The eight tests
"Accepted" means that the reply is the same page as before, twice. A success status alone isn't enough.

| Test | What is sent | Proof |
|---|---|---|
| JWT-01 | `alg` set to none in four spellings, without a signature | Accepted |
| JWT-02 | `alg` set to HS256, signed with the product's own public key in up to four text forms | Accepted |
| JWT-03 | Another test account's name and role, with the old signature | Accepted. The page may even be the other account's |
| JWT-04 | Nothing, at first: the gateway compares the signature with a list of weak secrets. Then a new token, signed with the secret that it found | Accepted |
| JWT-05 | A token signed with our own key, with `jwk`, `jku`, `x5u` or `kid` pointing to it | Accepted, while the same without the header is refused |
| JWT-06 | An unchanged token after its end, plus the allowed clock difference | Accepted |
| JWT-07 | An unchanged token 5 seconds after sign-out | Accepted, though it worked before and the sign-out succeeded |
| JWT-08 | A genuine token that names another issuer or audience | Accepted |

- **The public key** comes from the product's key list (JWKS) or from the API document.
- **The key host** for `jku` and `x5u` is our own server on the test network. The gateway writes a new key there for each run, and refuses a host that isn't on a private network. Without one, those two are left out, and the result says so.
- **JWT-06** waits at most 4 minutes, once for all pages. The clock difference is 60 seconds unless the owner's permission table has another `clock_difference_seconds`.
- **JWT-07 as a design risk:** if the documents say that sign-out doesn't cancel tokens, the AI gives the exact words. Code looks them up and marks the finding, and a reviewer rates it. It's never dropped.

## The list of weak secrets
[weak_secrets.yaml](../../gateway/weak_secrets.yaml) has 9,875 common words, defaults and their usual endings. A person approves the whole list, and any change cancels that. **It isn't approved yet**, so JWT-04 doesn't run.

```bash
uv run provenscan library show WEAK-SECRETS
uv run provenscan library approve WEAK-SECRETS --by "Your Name"
```

If a secret is found, the result says only that it's weak. The secret itself is never written down or shown.

## Changes
Nothing is changed with a changed token, because it's only ever sent with a request that reads. A person approves each request for another token and each sign-out. New sessions stay open until they end by themselves, except those of JWT-07.

## Limits of this version
- **Only tokens in the `Authorization` header.** A token in a cookie isn't tested.
- **Pages that need an ID or a search value are left out**, and so are requests that change data. They're listed as skipped. If they check tokens in another way than the other pages, a flaw there is missed.
- **Two uses by design look like JWT-08.** If a page is meant to accept tokens for two audiences, a reviewer must reject the finding.
- A very short token has to be fetched again and again, and a person approves each time.
- JWT-02 tries the common text forms of a key, and only HS256. JWT-05 signs only with RS256.
- JWT-06 can't test tokens that last longer than about 3 minutes. The test then counts as not completed.
- [The measurement](../../../../reports/jwt-checks.md) is on our own practice apps. Expect less on a real product.

## Check it
```bash
uv run pytest tests/test_jwt_*.py tests/test_gateway_forge.py tests/test_gateway_tokens.py
uv run python deploy/checks/area.py jwt     # three apps in real containers
uv run python deploy/checks/area.py jwt --all --report reports/jwt-checks.md
```
