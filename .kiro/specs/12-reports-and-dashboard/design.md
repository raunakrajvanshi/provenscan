# Design: Reports and dashboard

## Overview
A small server-rendered FastAPI site. All reports come from one `ReportData` object, so the plain and technical views can't disagree.

## Architecture
```
findings + score + coverage ─> ReportData ─┬─> owner report
                                           ├─> technical appendix
                                           └─> dashboard summary (totals only)
```

## Components and interfaces
| Route | Who can open it |
|---|---|
| `/projects` | Leaders, owners of their own projects, security team |
| `/projects/{id}/report` | Owner, named developers, security team |
| `/projects/{id}/technical` | Owner, named developers, security team |

## Data models
`ReportData` holds the project, run, score result, findings, coverage list and version details. `ProjectSummary` has no finding titles or endpoints, so details can't leak through it.

## Plain-language text
Each catalogue entry has reviewed plain text. The AI may adapt it to the project, but a reviewer approves the result. Severity, numbers and score come straight from data.

## Correctness properties
- **P1:** A dashboard response never contains a finding title, endpoint or evidence. Validates: 4.2
- **P2:** Every number in the report equals the stored score result. Validates: 1.1

## Error handling
Missing report data shows a clear "not available" message. Failed permission checks return the same reply as an unknown project.

## Testing strategy
An access test for every role and route, saved-page comparisons, accessibility checks, and a reading test with one non-technical person.

## Out of scope for the first version
Company sign-in, email delivery and ticket creation. The first version uses local test users.
