# Access checks (RBAC)

Finds people who can see or do things that their role shouldn't allow. The owner's permission table decides what's right, and code does the checking.

```
permission table ─┐
API document ─────┼─> cases (who tries what) ─> requests as each user ─> verdict ─> clean-up
accounts, records ┘        code                      code                 code       code
                            └── the AI can place routes that code couldn't, and suggest better input
```

## What counts as proof
| Verdict | Meaning |
|---|---|
| Flaw | The protected record's own text arrived, or a forbidden change could be read back. **It worked twice**, and the allowed user's request worked too |
| No flaw | The allowed user got it, and the other one didn't |
| Inconclusive | There was nothing to compare with, or it worked only once |
| Needs the owner | The table has no rule, or two that disagree, or even signed-out visitors get this data |

A status code is never proof, and neither is a friendly page. A finding is proven only if the owner's documents say which rule the route belongs to. If the AI placed the route, the finding stays unproven until a person confirms it.

## The eight tests
| Test | What code does | Changes data |
|---|---|---|
| RBAC-01 | Opens another person's record of the same kind | No |
| RBAC-02 | Reads, creates or changes what the role may not | Sometimes |
| RBAC-03 | Updates its own profile, and slips in a higher role | Yes |
| RBAC-04 | Calls a page that its own menu doesn't show, but the allowed user's does | No |
| RBAC-05 | Creates, changes or deletes what it may only read | Yes |
| RBAC-06 | Opens or lists another clinic's records | No |
| RBAC-07 | Looks for private fields in a record it may open | No |
| RBAC-08 | Keeps using an old session after the role is gone | Yes |

RBAC-02 and RBAC-04 differ only in the menu, so a page counts as one of them and never both.

## Changes
- Each change needs a person's approval through the gateway. Without it, nothing is sent and the test counts as failed.
- Only records made for that test and spare accounts are changed.
- What may be left is written down **before** each change, and crossed out once it's undone. So a crash can't hide it. `provenscan agent jobs RUN` shows it as `LEFT BEHIND`.
- If a job runs out of time in the middle of a change, it still cleans up.

## What the owner provides
| File | What's in it |
|---|---|
| Permission table | A rule for each role, action and resource: allowed or not, and for whose records. Optional: private fields, and `role_change_seconds`, up to 120, if a new role may take a moment |
| Accounts | One for each role, and two with separate records. Mark spare ones with `spare: true` |
| Records | A few test records with their ID and owner. Add `marker` if a record has no unique text of its own |
| API document | OpenAPI. Tags or paths that match the table's resources let code place the routes |

If the table or the accounts can't be used, the test is blocked with the reason before anything is sent. [table.py](table.py) has the exact format, and the practice app's `tester_pack` is an example.

## Limits of this version
- It understands the scopes `any`, `own_clinic` and `own`. Any other scope goes to the owner.
- Routes with more than one value in the path are listed as untested.
- The clean-up needs the product to have ways to read and delete a record. Without them, that change isn't tried.
- If the product gets slow, the gateway pauses the run. Tests that weren't reached count as not covered, and records that couldn't be removed are reported. Run the measurement below with nothing else going on.
- [The measurement](../../../../reports/rbac-checks.md) is on our own practice apps. Expect less on a real product.

## Check it
```bash
uv run pytest tests/test_rbac_*.py
uv run python deploy/checks/area.py rbac     # two apps in real containers, about 2 minutes
uv run python deploy/checks/area.py rbac --all --report reports/rbac-checks.md   # all 8, three times each, about 20 minutes
```
