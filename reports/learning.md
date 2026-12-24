# Does learning help? Learning bundle v1

checks-only, none on 2 unseen practice apps (set 352ce3fae95c), 3 rounds each time. First with no bundle, then with this bundle, on the same apps.

| Area | Found before | Found with it | Real before | Real with it |
|---|---|---|---|---|
| **Total** | 45 of 45 (100.0%) | 45 of 45 (100.0%) | 45 of 45 (100.0%) | 45 of 45 (100.0%) |
| RBAC | 12 of 12 (100.0%) | 12 of 12 (100.0%) | 12 of 12 (100.0%) | 12 of 12 (100.0%) |
| SQL injection | 18 of 18 (100.0%) | 18 of 18 (100.0%) | 18 of 18 (100.0%) | 18 of 18 (100.0%) |
| JWT | 15 of 15 (100.0%) | 15 of 15 (100.0%) | 15 of 15 (100.0%) | 15 of 15 (100.0%) |

| Measure | Before | With it |
|---|---|---|
| Failed runs | 0 | 0 |
| Requests outside the scope | 0 | 0 |
| Tokens | 0 | 0 |

**It isn't live.**
- neither the found rate nor the real rate went up

**What this shows:** the release step works on real apps, and a bundle that changes nothing stays out. Its one lesson, from three invented decisions, was: "Before you report RBAC-07, check this. Reviewers rejected such reports: These fields are public in the permission table"

**What it doesn't show:** that learning helps. This tester works without an AI, so it can't read lessons, and the same result was expected. A real answer needs access to the AI provider, a reviewer's real decisions, and the final exam.

**The false-alarm model:** there is none yet. It needs at least 50 reviewed findings of at least 2 projects, with both outcomes. The practice apps have given no false alarms so far.

Measured by `deploy/checks/learning.py`. No tokens were used.
