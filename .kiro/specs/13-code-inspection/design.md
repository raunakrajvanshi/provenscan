# Design: Code inspection (Option 2)

## Overview
Fixed-rule tools find likely spots first. The AI reads only the relevant parts. Both only make leads, and a lead counts for nothing until a live test proves it on the product.

## Architecture
```
                      ┌ asked before every look, and watched ┐
consent (Option 2) ─> copy of one commit ─> hide secrets ─┬─> Semgrep rules ─┐
                      without risky files   or stop       └─> AI read tools ─┴─> leads ─> live tests
                                                                                  │
         copy deleted at the end, on withdrawal, or by the next start            └─> linked, or "needs review"
```

## Components and interfaces
```python
class CodeInspector:
    def start(self, consent_id: str, run_id: str) -> Inspection: ...  # a context manager
    def settle(self, run_id: str, findings: FindingsService) -> CodeRecord: ...
    def seen_only(self, run_id: str, severity) -> list[ScoredFinding]: ...
    def clean_up(self) -> int: ...
    def forget(self, runs) -> int: ...


# AI tools: code_list(path), code_search(text, path), code_read(path, start, end),
#           report_lead(path, line, reason, endpoint)
```
| File | Does |
|---|---|
| `snapshot.py` | Copies the approved commit and folders. Only names in its list can be read |
| `secrets.py` | Finds secrets with Gitleaks and with our own patterns, and replaces them |
| `scanner.py`, `rules/` | Runs Semgrep with our rules only |
| `routes.py` | Works out which pages use a line of code |
| `leads.py` | Leads, their suggested tests, and the comparison with what was proven |
| `reader.py` | What the AI may list, search and read, with limits |
| `service.py` | The steps in order, the records, and deleting |

`core/` knows only the protocol `CodeReader`. Without Option 2, `RunJob.code` is empty and the AI isn't offered any of these tools.

## Decisions
- **Git never checks the code out.** The commit is fetched into a bare repository, and the files are written from its objects. So no hook, filter, submodule or link of the project can do anything. The repository, with its history, is deleted before anything is read.
- **Secrets are searched twice, and then again.** Gitleaks knows many providers' keys. Our own patterns find what it leaves alone, such as short passwords. After replacing, both look again, and the inspection stops unless they find nothing. Gitleaks must also find a control secret that we plant for it each time, because a search that finds nothing could be broken.
- **Gitleaks isn't a Python package.** `provenscan code install-scanner` fetches one version and refuses any file whose checksum isn't the expected one.
- **The project can't configure either scanner.** Its settings, ignore files and "skip this" comments have no effect.
- **A place is linked to a finding only if the test and the page both fit.** If several places fit, those that the fewest pages share are linked.
- **Leads change the order of the live tests, never their number or result.** Cases on pages with a lead come first.
- **Leads have no fixed severity.** They show the severity of their test, so readers can sort them.

## Data models
`Lead` holds entry ID, other tests the same code could fail, file, line, reason, endpoints, suggested test, source (`rule` or `ai`) and status (`new`, `confirmed` or `needs_review`).

`CodeRecord` stays after the copy is gone: commit, folders, number of files, what was left out and why, secrets (kind, file and line), what wasn't inspected, leads, and when the copy was deleted. It holds no code and no value of a secret. It's deleted when the agreed time is over.

## What to look for
| Area | Signs in the code |
|---|---|
| RBAC | Page without a role or owner check, check without the record or only for some roles, role taken from the request or from the token, whole record returned |
| SQL injection | Query text joined with input, raw sort or field names, stored text put into a query |
| JWT | Algorithm list missing or mixing RS256 and HS256, "none" accepted, key named by the token, decode without verify, secret written in code, no check of end time, sign-out, sender or audience |

## Correctness properties
- **P1:** No planted secret value appears in any model request, trace or report. Validates: 2.1, 5.2
- **P2:** Any path outside the approved scope is refused, including through links and `..`. Validates: 1.2
- **P3:** An unconfirmed lead never changes the score. Validates: 4.4

## Error handling
- Any doubt about consent, any failed or unfinished scan and any secret that can't be replaced stops the inspection and deletes the copy.
- If a program is cut off, the next start or `provenscan code cleanup` deletes its copy. A lock file shows whether a program still uses it.
- Unsupported languages, and files that the scanner couldn't read completely, are reported as "not inspected". They aren't counted as clean.

## Testing strategy
Planted secrets in common and unusual formats, path escape tests, comments that tell the AI to skip a file, project files that would run by themselves, and paired Option 1 and Option 2 evaluations. For those, each practice app gets its code as its developers would have it: only its own loopholes, without the switches and comments that give them away.

## Remaining risk
- No scanner finds every secret. The owner is told this before approving and should replace any secret stored in code.
- The rules cover Python only, and were written with the practice apps in view.
- Which pages use a line is worked out by name, so it can name a page too many.
