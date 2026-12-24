# Reports and dashboard

Shows the score and what to fix, in plain words for owners and in detail for developers. Leaders get one page with the totals of every project. The site only shows things: nothing can be tested, decided or changed there.

**See it first:** open the pages of an invented project, [report](../../../examples/report/report.html), [technical details](../../../examples/report/technical.html) and [projects](../../../examples/report/projects.html), in a browser.

## Use it
```bash
uv run provenscan report account "Olive Owner" --by "Sam Security"         # asks for a password
uv run provenscan report account "Lena Leader" --leader --by "Sam Security"
uv run provenscan report allow PROJECT "Dev Developer" --by "Olive Owner"  # `disallow` takes it back
uv run provenscan report serve                                             # http://127.0.0.1:8095
uv run provenscan report views                                             # who opened what
uv run provenscan report cleanup                                           # delete what is due
uv run provenscan report remove-account "Olive Owner" --by "Sam Security"
```
The site needs a score to show. `provenscan score make RUN` [calculates one](../scoring/README.md).

## Who sees what
| Role | Comes from | Totals | Details |
|---|---|---|---|
| Owner | The newest permission with every approval | Own projects | Own projects |
| Named developer | A list that the owner or a security lead keeps | Those projects | Those projects |
| Security team | The security leads in the consent policy | Every project | Every project |
| Leader | A mark on the account | Every project | None |

- An account alone opens nothing. The rights are checked again for every page.
- A forbidden project gets the same reply as one that doesn't exist.
- Every view, download, sign-in and refusal is written to a sealed log first. If that isn't possible, nothing is shown.
- What the overview may show has no field for a finding, an endpoint or a reason, so none can slip in.

## What the reports say
| Page | Has |
|---|---|
| Report | Score, label, main reason, how many tests were completed, option, what to fix first, then each problem: what could happen, how serious it is, who should fix it, what to ask for |
| Technical details | Endpoints, requests and replies without secrets, control results, steps, fix, sources, how every test ended. With Option 2 also file and line, what was read of the code, secrets to replace (never their values), and places that no test confirmed |
| Projects | Latest score, change, tests completed, option and permission, by name. There is no ranking |

- **Every number is the stored one.** If findings have changed since, the page says so, and the number stays.
- A paused or incomplete check has that word in place of a number.
- A change is shown only if the rules and the tests are the same as last time. Otherwise it says "not directly comparable".
- **The plain texts are in [plain.yaml](plain.yaml).** A reviewer reads them with `provenscan library show PLAIN-TEXTS` and approves them with `library approve PLAIN-TEXTS`. **Nobody has done that yet,** so every report with a problem in it says that its explanations haven't been checked.

## Deleting details
The [permission](../consent/README.md) says how long details are kept after it ends or is withdrawn (`keep_details_days`, 30 unless stated otherwise). After that the site no longer shows them, and deletes them within the hour. `report cleanup` does the same without the site.

| Deleted | Kept |
|---|---|
| Evidence, claims, plans, traces, saved replies and records of the code inspection | The score without what was found |
| Findings, their history, and [what was learned from them](../learning/README.md), once no permission of the project allows keeping them | The permission |
| | The gateway's log of what was sent, which is our proof of what we did |

**Not included:** the project's documents in the search library (`provenscan library forget --project ...`), files that somebody downloaded, and backups.

## Limits of this version
- **It works on this computer only.** There is no company sign-in and no HTTPS, so don't put it on a network.
- **Names are typed, not verified.** Anyone who can run the command can create an account in any name, also the owner's.
- After five tries for a name, its sign-in is closed for five minutes. Someone could use that to keep a person out.
- A restart signs everyone out.
- No non-technical person has read the report yet. [The reading test](../../../examples/report/README.md) takes ten minutes.

## Checks
```bash
uv run pytest tests/test_reports_*.py
uv run python -m tests.report_samples     # writes the example pages again, after a change that was meant
```
