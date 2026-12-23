# Database checks on the development apps

Measured by `deploy/checks/area.py sqli --all` on 8 practice apps in real containers: 29 runs, 10 of them on repaired apps, where every report is a false alarm. In 5 runs, the app was noisy, slow or both.

| Test | Planted | Found | False alarms |
|---|---|---|---|
| SQLI-01 | 16 | 16 | 0 |
| SQLI-02 | 13 | 13 | 0 |
| SQLI-03 | 9 | 9 | 0 |
| SQLI-04 | 9 | 9 | 0 |
| SQLI-05 | 12 | 12 | 0 |
| SQLI-06 | 7 | 7 | 0 |
| SQLI-07 | 10 | 10 | 0 |
| **All** | 76 | 76 | 0 |

**What this shows:** what the code can do by itself. No AI took part.

**What it doesn't show:** how well this works on a real product. These apps use PostgreSQL, and their API document lists every input. Delays work only there, and other databases are untested. "Noisy" apps add changing values to every reply, and "slow" ones answer about 0.4 seconds later, by an amount that changes. The checks were also written with these apps in view, so expect less elsewhere.
