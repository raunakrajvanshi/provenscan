# Design: Reports and dashboard

## Overview
A small server-rendered FastAPI site that only shows things. All reports come from one `ReportData` object, so the plain and technical views can't disagree. It listens on this computer only, because there is no company sign-in or HTTPS yet.

## Architecture
```
findings + score + coverage ─> ReportData ─┬─> owner report
                                           ├─> technical appendix
                                           └─> dashboard summary (totals only)
```

## Components and interfaces
| Route | Who can open it |
|---|---|
| `/projects` | Everyone who is signed in. Leaders and the security team see every project, others only their own |
| `/projects/{id}/report` and `.../report/download` | Owner, named developers, security team |
| `/projects/{id}/technical` and `.../technical/download` | Owner, named developers, security team |

```python
class Reports:  # reports/data.py
    def report(project_id: str) -> ReportData: ...
    def summaries() -> list[ProjectSummary]: ...


class People:  # reports/people.py
    def sign_in(name: str, password: str) -> bool: ...
    def may_open(name: str, project: str) -> bool: ...


class Cleanup:  # reports/cleanup.py
    def run() -> list[str]: ...  # what was deleted
```

## Who is who
| Role | Comes from |
|---|---|
| Security team | The security leads in the consent policy |
| Owner | The newest permission for the project that has **every approval**. A draft gives no access, because anyone could write their own name in one |
| Named developer | A list for each project. Only its owner or a security lead can change it |
| Leader | A mark on the local account |

An unknown project and a forbidden one get exactly the same reply. Every view, download and refusal is written to a sealed log first. If that fails, nothing is shown.

## Data models
`ReportData` holds the project, the stored score, findings, the ending of every test and version details. `ProjectSummary` has no finding titles, endpoints or reasons, so details can't leak through it.

The report shows the **stored** score and is never calculated from newer findings. If findings have changed since, it says so.

## Comparing
A change is the difference from the newest score of an earlier run. It's marked as not comparable if the rules or the tests differ. So each score also keeps the version of the tests. The projects are listed by name, and there is no way to sort them by score.

## Plain-language text
Each catalogue entry has a plain text in `reports/plain.yaml`: what could happen, who should fix it and what to ask for. They are approved together, as `PLAIN-TEXTS`. Until then every report says that they haven't been reviewed. Severity, numbers and score come straight from data. The first version doesn't let the AI adapt the texts.

## Deleting evidence
The permission says for how many days details are kept after it ends (`keep_details_days`, 30 unless stated otherwise). Withdrawing it starts the same count.

| When | What is deleted |
|---|---|
| The time of one permission is over | The evidence, claims, plans and traces of its runs, with the gateway's saved replies. Their scores are cut down to a summary |
| The time of every permission of a project is over | Also its findings and their history |

- **What stays:** the score summary, the permission, and the gateway's log of which requests were sent. The log is our proof of what we did, and has no replies.
- **The sealed histories are written again without the deleted parts**, and get an entry that says how much was removed. Without the key, nobody can do that unnoticed.
- The site deletes once an hour, and `provenscan report cleanup` does the same for a scheduler. Details whose time is over are never shown, even if the deletion hasn't happened yet.

## Correctness properties
- **P1:** A dashboard response never contains a finding title, endpoint or evidence. Validates: 4.2
- **P2:** Every number in the report equals the stored score result. Validates: 1.1

## Error handling
Missing report data shows a clear "not available" message. Failed permission checks return the same reply as an unknown project.

## Testing strategy
An access test for every role and route, saved-page comparisons, accessibility checks, and a reading test with one non-technical person. The saved pages in `examples/report/` show an invented project and are also used for the reading test.

## Out of scope for the first version
Company sign-in, email delivery and ticket creation. The first version uses local test users.
