# Token checks on the development apps

Measured by `deploy/checks/area.py jwt --all` on 8 practice apps in real containers: 29 runs, 10 of them on repaired apps, where every report is a false alarm. In 5 runs, the app was noisy, slow or both.

| Test | Planted | Found | False alarms |
|---|---|---|---|
| JWT-01 | 12 | 12 | 0 |
| JWT-02 | 9 | 9 | 0 |
| JWT-03 | 16 | 16 | 0 |
| JWT-04 | 13 | 13 | 0 |
| JWT-05 | 10 | 10 | 0 |
| JWT-06 | 13 | 13 | 0 |
| JWT-07 | 12 | 12 | 0 |
| JWT-08 | 16 | 16 | 0 |
| **All** | 101 | 101 | 0 |

**What this shows:** what the code can do by itself. No AI took part.

**What it doesn't show:** how well this works on a real product. Each flaw here sits on a page of its own, and the pages need no ID or search value, because others are left out. The API document lists the public key and every kind of token. Tokens in cookies are untested. "Noisy" apps add changing values to every reply, and "slow" ones answer about 0.4 seconds later, by an amount that changes. The checks were also written with these apps in view, so expect less elsewhere.
