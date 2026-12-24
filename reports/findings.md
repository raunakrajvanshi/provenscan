# The life of a finding, on a practice app

Measured by `deploy/checks/findings.py` in real containers. One development app had all 23 loopholes. Then it was switched off, half repaired, repaired and broken again.

| Area | Loopholes | Findings | Proven twice | Fixed while it was off | Fixed when half repaired | Fixed when repaired | Reopened when broken again |
|---|---|---|---|---|---|---|---|
| RBAC | 8 | 8 | all | none | half | all | all |
| SQLI | 7 | 7 | all | none | half | all | all |
| JWT | 8 | 8 | all | none | half | all | all |

"Half" means exactly the loopholes that were repaired in that version, and no others. No request left the scope, and nothing was left behind.

**What this doesn't show:** how it works on a real product. The repairs here are complete and change nothing else. A real new version may also change its pages, and then a retest often can't tell. It says so and leaves the finding open. The reviewer was made up.
