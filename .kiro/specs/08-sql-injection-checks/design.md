# Design: SQL injection checks

## Overview
Code finds the inputs, fills in approved templates, sends them and judges the replies. The AI can't write a database command. It may suggest a plain word that finds something, and an input that it noticed in a request is added to the list.

## Check table
| ID | Technique | Proof | Control |
|---|---|---|---|
| SQLI-01 | Error-based | A database error comes with one extra quote, each time | A doubled quote gives no error |
| SQLI-02 | Boolean blind | True and false replies differ consistently | Two true conditions match, and the escaped text doesn't |
| SQLI-03 | Time-based blind | Delay follows the value requested | Zero-delay version, and ordinary replies in between |
| SQLI-04 | UNION | Constant marker appears in the results | Marker sent as plain text |
| SQLI-05 | Login bypass | Signed in as the named test account | Same login with a wrong password |
| SQLI-06 | Sort, number, filter and ID fields | An order, a sum or a condition is worked out | Another true condition, and an unknown word |
| SQLI-07 | Second-order | Stored marker affects a later query | Plain stored text |

SQLI-05 and SQLI-07 can create sessions or records, so they go through gateway approval.

## Decisions
- **One flaw, one finding.** It's filed under the most direct test that shows it: an error on the page (SQLI-01), a row on the page (SQLI-04), yes or no (SQLI-02), then a delay (SQLI-03). This follows the catalogue's "applies when".
- **SQLI-01 to 04 test text fields, and SQLI-06 the others.** Values in sort, number, ID, page and filter fields are often not written between quotes, so they need other templates.
- **No `OR`, ever.** It could widen an `UPDATE` or `DELETE` that uses the same input. If no value is known that finds something, SQLI-02 adds an empty row with `UNION SELECT NULL` instead.
- **Templates are approved as one file,** with a digest. Any change cancels the approval. Code also refuses harmful templates itself, so a hasty approval can't let one through.
- **SQLI-03 uses PostgreSQL's `pg_sleep`,** with 0, 1 and 2 seconds and at most 4 waits for each address, because the gateway allows 5. Other databases can be added once there is one to test with.
- **SQLI-05 needs the gateway's help.** The gateway fills in the username, the ending and the password, and keeps the session. The check only learns the session's name, and then compares the account's own page.
- **Requests that change data** aren't tested, except sign-in forms and a person's own text. Their inputs are listed as skipped.
- **After a server error,** two ordinary requests follow. They show that the product still works, and keep the gateway from mistaking the test for a product in trouble.

## Components and interfaces
```python
class TemplateSet:
    def build(self, name: str, **parts: object) -> str: ...  # raises unless the result matches
    def which(self, value: str) -> str: ...  # the template that a value comes from


def read_inputs(document, routes, access) -> list[InputField]: ...
def observe(known, routes, method, path, query, headers) -> list[InputField]: ...
def judge_error(rounds: Sequence[ErrorRound]) -> Judged: ...
def judge_boolean(rounds: PairRounds) -> Judged: ...
def judge_timing(normal: Sequence[float], probes: Sequence[TimedResult]) -> Judged: ...


class SqlChecker(Worker):  # offered to the AI by the session
    async def sections(self, entry: str) -> dict[str, Sequence[object]]: ...
    async def carry_out(self, case_id: str, hints: Hints) -> CheckResult: ...
```
The AI uses `list_cases` and `check_cases`, the same tools as for access tests.

## Data models
`InputField` holds route, location, name, type, sample value and whether it was only seen in a request. Its `kind` decides which tests fit, and `why_not` says why it's skipped. `Template` holds ID, tests, text and the reason for the reviewer. `SignInAttempt` holds an account alias, "right" or "wrong", and an ending. Each case ends as a flaw, no flaw, inconclusive, skipped or blocked, and is saved in the ledger.

## Correctness properties
- **P1:** Every value sent matches an approved template or is a plain word. Validates: 3.1, 3.2
- **P2:** Random noise in replies doesn't produce a boolean verdict. Validates: 4.1
- **P3:** Uniform slowness doesn't produce a timing verdict. Validates: 4.2

## Error handling
If a baseline is too unstable, timing is inconclusive. If the gateway pauses the run, pending probes are dropped and not sent later. What a test changes is noted before the change and put back afterwards. What can't be put back is reported.

## Testing strategy
A template review by the security lead, simulated noisy and slow replies, attempts to break out of the templates, and vulnerable and repaired app runs for all seven entries.
