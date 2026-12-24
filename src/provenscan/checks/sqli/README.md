# Database checks (SQL injection)

Finds inputs that a database treats as commands. The proof is always a harmless difference in the replies. No table is read, and no data is changed or copied.

```
API document ────┐
seen in requests ┴─> inputs ─> approved templates ─> gateway ─> replies ─> verdict
                     code      filled in by code                 repeated    code
                       └── the AI can suggest a plain word that finds something, and notice inputs
```

## What may be sent
Every database text comes from [sql_templates.yaml](../../../../library_data/sql_templates.yaml). Code fills in only plain words and numbers, and then checks that the result still matches the template.

- **A person approves the whole file.** Any change, even of one letter, cancels the approval, and no database test runs without it. **It isn't approved yet.**
- Code refuses a template that writes, reads a table, or uses `OR`, whoever approves it. `OR` can turn a change of one record into a change of all of them.
- The AI can't write database text. If its own request looks like some, it isn't sent.

```bash
uv run provenscan library show SQL-TEMPLATES
uv run provenscan library approve SQL-TEMPLATES --by "Your Name"
```

## The seven tests
| Test | What code does | Proof | Control |
|---|---|---|---|
| SQLI-01 | Adds one quote | The database's own error is on the page | A doubled quote, which is correct, gives no error |
| SQLI-02 | Adds a true or a false condition | The reply follows the condition | Another true condition, and the same text written correctly |
| SQLI-03 | Asks the database to wait 0, 1 or 2 seconds | The reply takes that much longer | Ordinary replies in between, and a wait of zero |
| SQLI-04 | Adds one row that holds only our own marker | The marker appears as a value in the results | The marker as an ordinary value |
| SQLI-05 | Ends the username of a spare account early | It's signed in with a wrong password | The same without the ending is refused |
| SQLI-06 | Sorts by an expression, or writes 3 as 4-1 | The order or the record follows the result | Another true expression, and an unknown word |
| SQLI-07 | Saves a marker with a condition as a spare account's text | A later page follows the condition | A plain saved text |

- **SQLI-01 to 04** test text fields. **SQLI-06** tests sort, number, ID, page and filter fields, which are often written without quotes.
- One flaw often shows in several ways. It's reported once, under the most direct one: an error on the page, then a row on the page, then yes or no, then a delay.
- **An error alone is only a lead.** So is anything that happened once. Each condition is asked 3 times in mixed order.

## Changes
SQLI-05 opens sessions, and SQLI-07 changes a text of two spare accounts. A person approves each request. The sessions are signed out and the texts put back. Anything that may be left is written down before the change and shown as `LEFT BEHIND` by `provenscan agent jobs RUN`.

The gateway fills in the username and the password of a sign-in attempt, so nothing else learns them.

## Tested, skipped or blocked
`provenscan agent jobs RUN` lists every input with its result, or the reason why it was skipped:

- Its request can change data. Only sign-in forms and a person's own text are tried, because they can be put right again.
- It's a cookie. The gateway doesn't send one together with a test account.
- It isn't text or a number, or its path needs several values.

## Limits of this version
- **Only PostgreSQL is tested.** SQLI-03 works only there. The other tests use ordinary SQL, but nobody has tried them on another database.
- Most fields of requests that change data are skipped, so a flaw there is missed. With Option 2, [code inspection](../../code_inspection/README.md) looks at them, but can't prove anything.
- Rows with more than 8 columns, and results that show only numbers, are not found by SQLI-04.
- SQLI-03 needs steady reply times. Otherwise the result is "inconclusive", not a guess.
- If a sign-in form isn't a name and a password in JSON, SQLI-05 doesn't try it.
- [The measurement](../../../../reports/sqli-checks.md) is on our own practice apps. Expect less on a real product.

## Check it
```bash
uv run pytest tests/test_sqli_*.py tests/test_gateway_attempts.py
uv run python deploy/checks/area.py sqli     # three apps in real containers
uv run python deploy/checks/area.py sqli --all --report reports/sqli-checks.md
```
