# Design: Code inspection (Option 2)

## Overview
Fixed-rule tools find likely spots first. The AI reads only the relevant parts and turns them into leads for live testing.

## Architecture
```
approved commit ─> copy ─> remove excluded files ─> hide secrets ─┬─> Semgrep rules ─┐
                                                                  └─> AI read tools ─┴─> leads ─> live proof
```

## Components and interfaces
```python
def snapshot(scope: CodeScope) -> Snapshot: ...
def redact(snapshot: Snapshot) -> RedactionReport: ...
def scan_rules(snapshot: Snapshot) -> list[Lead]: ...


# AI tools: code_list(path), code_search(text), code_read(path, start, end)
```
Secret scanning uses a dedicated scanner (Gitleaks is the starting choice). Code scanning uses Semgrep with our own reviewed rules, run without sending usage data.

## Data models
`Lead` holds entry ID, file, line, reason, suggested test, source (`rule` or `ai`) and status (`new`, `confirmed` or `needs_review`).

## What to look for
| Area | Signs in the code |
|---|---|
| RBAC | Route without a role or owner check, role taken from the request body |
| SQL injection | Query text joined with input, raw sort or field names |
| JWT | Algorithm list missing or mixing RS256 and HS256, decode without verify, secret written in code, no expiry check |

## Correctness properties
- **P1:** No planted secret value appears in any model request, trace or report. Validates: 2.1, 5.2
- **P2:** Any path outside the approved scope is refused, including through links and `..`. Validates: 1.2
- **P3:** An unconfirmed lead never changes the score. Validates: 4.4

## Error handling
Unsupported languages are reported as "not inspected". They aren't counted as clean.

## Testing strategy
Planted secrets in common and unusual formats, path escape tests, comments that tell the AI to skip a file, and paired Option 1 and Option 2 evaluations.

## Remaining risk
No scanner finds every secret. The owner is told this before approving and should replace any secret stored in code.
