# Access checks on the development apps

Measured by `deploy/checks/rbac.py --all` on 8 practice apps in real containers, 3 times each: 24 runs, 6 of them on repaired apps, where every report is a false alarm.

| Test | Planted | Found | False alarms |
|---|---|---|---|
| RBAC-01 | 12 | 12 | 0 |
| RBAC-02 | 12 | 12 | 0 |
| RBAC-03 | 15 | 15 | 0 |
| RBAC-04 | 12 | 12 | 0 |
| RBAC-05 | 15 | 15 | 0 |
| RBAC-06 | 12 | 12 | 0 |
| RBAC-07 | 9 | 9 | 0 |
| RBAC-08 | 15 | 15 | 0 |
| **All** | 102 | 102 | 0 |

**What this shows:** what the code can do by itself. No AI took part.

**What it doesn't show:** how well this works on a real product. These apps come with a complete permission table, named test records and unique text in every record. A real one may have gaps, and that's where the AI and the owner are needed. The checks were also written with these apps in view, so expect less elsewhere.
