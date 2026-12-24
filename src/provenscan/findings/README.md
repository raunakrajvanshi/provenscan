# Findings and review

Turns claims into findings. Code repeats each proof without the AI, a person decides, and code checks the fix later.

```
claim ──> repeated twice by code ──> proven ──> a person ──> confirmed ──> retest ──> fixed
                    │                               │              ^                     │
                    └──> unproven, with the reason  └──> rejected  └───── it's back ─────┘
```

## Use it
```bash
uv run provenscan findings list PROJECT
uv run provenscan findings show F-...                                   # the proof, with its requests and replies
uv run provenscan findings confirm F-... --by "Your Name"
uv run provenscan findings confirm F-... --by "Your Name" --severity low --reason "..."
uv run provenscan findings reject F-... --by "Your Name" --reason "..."
uv run provenscan findings severity F-... high --by "Your Name" --reason "..."
uv run provenscan findings merge F-1 F-2 --by "Your Name" --reason "..."
uv run provenscan findings split F-1 --endpoint "GET /notes/{id}" --by "Your Name" --reason "..."
uv run provenscan findings history F-...
uv run provenscan findings waiting PROJECT RUN                          # why the report is still a draft
```

**There is no command yet that starts a real run, a replay or a retest.** Those are functions of `FindingsService`, and so far only the tests and the container check call them.

## The states
| State | Meaning | Who sets it |
|---|---|---|
| `candidate` | Claimed, but not repeated yet. Also if consent, a limit or a missing approval is in the way | Code |
| `unproven` | Repeating it failed, or it rests only on the AI's word | Code |
| `proven` | It worked in two whole replays, and the controls held | Code |
| `confirmed`, `rejected` | A person's decision | A named reviewer |
| `fixed` | A retest got a clear "no" twice for every proof | Code |

## How a proof is repeated
Each check module gives a **recipe**: the test, the request, the input and the accounts. It isn't a list of saved requests, because tokens expire and test records are removed. The check builds the same case again with new sessions, new marks and new controls.

- **Two whole replays** must work. The record itself can't be saved as proven with fewer.
- **A held replay stays pending.** If the first one worked, it still counts in the next run. SQLI-03 always needs two runs, because the gateway allows few delays for each page.
- **What rests on the AI's word stays unproven:** a claim that no check covers, or a route that the AI matched to a permission rule.

## One problem, one finding
Findings with the same test and the same path are one finding, with every endpoint listed. All JWT findings of one test are one finding too, and so are those of RBAC-08, because products usually check tokens and sessions in one place. This is a guess, since nobody has looked at the code. A reviewer can split or merge, and later runs follow that.

## Retests
| What happens | Result |
|---|---|
| Every proof fails twice, and the ordinary user's request still works | Fixed |
| Any proof still works | Stays open, or is reopened. Only the endpoints that are still affected are listed |
| The product is off, a page changed, or the case is no longer in the documents | Nothing changes, and the reason is kept |
| Only the database error is hidden now | Stays open, because the other ways to show an injection are tried too |

A later run that finds the same problem also reopens it, after two replays. A rejected finding stays rejected, unless it appears at an endpoint that the reviewer hasn't seen.

## Records
`data/findings.db` is a sealed, append-only history, like the one for permissions. It keeps who decided what, when and why. Evidence has the requests and replies of a proof, the accounts, the versions and the time. Passwords, tokens and personal data are removed, long replies are cut, and at most 24 requests are kept for each replay. The gateway has the rest under the same IDs.

Evidence is deleted [when its agreed time is over](../reports/README.md), and the findings too if no permission of the project allows keeping them. The history is then sealed again without them, and says how much was removed.

`link_code` notes the file and line of a proven problem, for Option 2. [Code inspection](../code_inspection/README.md) does this once a live test has proven the problem.

## Learning from decisions
Each decision and its reason go on to [self-learning](../learning/README.md). Give the reason in your own words, because copied text of the project is left out there. `provenscan learning queue PROJECT` lists what waits for a review, in a useful order.

## When the report can be final
`findings waiting` lists what is left: findings without a review, proofs that must still be repeated, "not applicable" that nobody has decided about, tests that haven't finished, and claims of the run that were never taken in. The [score](../scoring/README.md) uses the same list, and is a draft until it's empty.

## Limits of this version
- **A name is only text.** Nobody checks that the reviewer is who they say they are.
- **After a repair of JWT-03, run all token tests again.** While a page checks no signature at all, JWT-01, 02, 04 and 05 can't show anything there.
- If a repair removes a request completely, a retest can't tell. The finding stays open until a person rejects it with that reason.
- [The measurement](../../../reports/findings.md) is on one of our own practice apps.

## Checks
```bash
uv run pytest tests/test_findings_*.py
uv run python deploy/checks/findings.py     # every kind of finding, from claim to fix and back
```
