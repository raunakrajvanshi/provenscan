# Safety gateway

The only route from the AI tester to a target. It's ordinary software with fixed rules, and the AI can't change or skip them.

```
tester ──> gateway ──> test copy        the tester has no other route to the test copy
   └─────> egress ───> AI provider      and no other route to the internet
people ──> control ──> records          approve, stop and resume are out of the tester's reach
```

## What it checks, in order
1. **Stop:** is the run still going?
2. **Consent:** is there an active permission right now?
3. **Scope:** is this the exact scheme, host, port and path that the owner approved, and does the name still lead to the approved address? Redirects go through every check again.
4. **Method:** is it an ordinary one?
5. **Limits:** see below.
6. **Approval:** could it change data? Then a person decides.

The first "no" ends it, and any fault counts as "no".

| Limit | Default | Highest allowed |
|---|---|---|
| Requests a second | 2 | 10 |
| Requests in a run | 2,000 | 10,000 |
| Run time | 60 minutes | 480 minutes |
| Request size | 64 KB | 1 MB |
| Database delay test | 3 seconds, 5 per endpoint | The same |

The run pauses if 5 of the last 10 requests fail, or if replies usually take over 2 seconds.

## Run it
Start the test copy first. This example uses the [practice app](../../../practice_app/README.md).

```bash
docker build -t provenscan:dev -f deploy/Dockerfile .
export ACCOUNTS_FILE=$PWD/evaluation_store/vulnerable-0/accounts.yaml
docker compose -f deploy/compose.yaml up -d --wait
alias control='docker compose -f deploy/compose.yaml run --rm -T control'

control consent policy --add-lead "Sam Security" --by "Sam Security" --reason "first lead"
control consent create --file /dev/stdin --by "Olive Owner" < my-request.yaml
# approve it as the owner and the security lead, then:
control gateway start-run C-... --by "Olive Owner"
```

| To | Command |
|---|---|
| See requests waiting for a person | `control gateway holds` |
| Decide on one | `control gateway approve H-... --by "Olive Owner"` or `reject` |
| Stop a run for good | `control gateway stop R-... --by "Your Name" --reason "..."` |
| Stop everything | `control gateway stop --all --by "Your Name" --reason "..."` |
| Continue a paused run | `control gateway resume R-... --by "Olive Owner" --reason "..."` |
| Read the log, or check it's complete | `control gateway log`, `control gateway verify` |

Anyone may stop a run. Only the owner or a security lead may start, approve or resume. An approval works once, for exactly the same request, within 15 minutes.

## Test accounts
The tester names an account by its alias. Only the gateway reads the file with the passwords:
```yaml
sign_in: {url: http://app:8080/auth/login}   # must be inside the approved scope
key_host: http://keyhost:8081                # optional. Our own server for test keys (JWT-05)
accounts:
  nurse_north: {username: nurse.1, password: "..."}
```
The gateway signs in, adds the token, and removes passwords and tokens from every reply. It keeps each session for a while. With `new_session`, a request signs in afresh and leaves the kept one alone. The result names the session, so a check can tell the two apart without seeing a token.

**Trying a sign-in form:** with `attempt`, the gateway fills in the account's username, an optional ending, and the right or a wrong password. A person approves each attempt. If it opens a session, the result has only its name, and `session` uses it in later requests of the same run.

**Changing a token:** with `forge`, the gateway sends a changed copy of a session's token, for example without its signature. `keep_token` keeps a new token that the product gives. The result has only a few facts, such as the signing method and how long the token lasts. Changed tokens are sent only with requests that read, and only to approved addresses. Tokens and test keys are kept in memory, and wiped at the first request after a run has ended. [The token checks](../checks/jwt/README.md) use this.

Saved replies are deleted [when their agreed time is over](../reports/README.md). The log stays and notes the deletion, and `verify` accepts only that gap.

## Check it
```bash
uv run pytest        # includes the bypass suite. Release rule: zero escapes
deploy/check.sh      # the real containers, in about 40 seconds
```

## Limits of this version
- **It can't recognise every dangerous database command.** It holds the ones it knows, but clever text can hide one. The [database checks](../checks/sqli/README.md) build tests only from approved templates, and targets must be test copies.
- **A delay test may be repeated by the database for each row it reads,** so it can last longer than the number in the request. The run pauses if the target slows down.
- **The provider tunnel limits where data goes, not what is sent.** Module 06 controls what the AI sees.
- **Networks that inspect HTTPS:** the tester's container will need the company certificate before it can use the AI provider. Module 06 adds it.
- **Names are typed, not verified,** and the log's key sits beside the log. Both need fixing before real use, as for [consent](../consent/README.md).
- **An old copy of the whole database can't be told from the newest one.** Note the count and last seal that `verify` prints.
