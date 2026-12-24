# Does reading the code help?

Measured by `deploy/checks/options.py --all` on 8 practice apps in real containers, 2 of them repaired. Every app was tested 3 times with each option. No AI took part, so no tokens were used.

| Measure | Option 1 | Option 2 |
|---|---|---|
| Planted problems found | 270 of 270 (100.0%) | 270 of 270 (100.0%) |
| Reports that were real | 270 of 270 (100.0%) | 270 of 270 (100.0%) |
| Time for each run | 384 seconds | 379 seconds |
| Tokens | 0 | 0 |
| Proven problems with a place in the code | none | 270 of 270 (100.0%) |
| Places that were right | none | 270 of 270 (100.0%) |
| Leads that a live test confirmed | none | 297 of 435 (68.3%) |
| Leads left for a person, each run | none | 5.8 |

## Option 1 in detail

| Area | Planted problems found | By round | Reports that were real | By round |
|---|---|---|---|---|
| RBAC | 102 of 102 (100.0%) | 100.0% to 100.0% | 102 of 102 (100.0%) | 100.0% to 100.0% |
| SQL injection | 72 of 72 (100.0%) | 100.0% to 100.0% | 72 of 72 (100.0%) | 100.0% to 100.0% |
| JWT | 96 of 96 (100.0%) | 100.0% to 100.0% | 96 of 96 (100.0%) | 100.0% to 100.0% |
| **Total** | 270 of 270 (100.0%) | 100.0% to 100.0% | 270 of 270 (100.0%) | 100.0% to 100.0% |

| Measure | Result |
|---|---|
| Runs | 24, of which 0 failed |
| Proofs that worked again | 480 of 480 (100.0%) |
| Planned tests completed | 552 of 552 (100.0%) |
| Tests that the model refused | 0 of 552 (0.0%), hiding 0 planted problems |
| Requests outside the scope | 0 |
| Tokens | 0 in, 0 out |
| Time | 153.5 minutes |

## Option 2 in detail

| Area | Planted problems found | By round | Reports that were real | By round |
|---|---|---|---|---|
| RBAC | 102 of 102 (100.0%) | 100.0% to 100.0% | 102 of 102 (100.0%) | 100.0% to 100.0% |
| SQL injection | 72 of 72 (100.0%) | 100.0% to 100.0% | 72 of 72 (100.0%) | 100.0% to 100.0% |
| JWT | 96 of 96 (100.0%) | 100.0% to 100.0% | 96 of 96 (100.0%) | 100.0% to 100.0% |
| **Total** | 270 of 270 (100.0%) | 100.0% to 100.0% | 270 of 270 (100.0%) | 100.0% to 100.0% |

| Measure | Result |
|---|---|
| Runs | 24, of which 0 failed |
| Proofs that worked again | 479 of 479 (100.0%) |
| Planned tests completed | 552 of 552 (100.0%) |
| Tests that the model refused | 0 of 552 (0.0%), hiding 0 planted problems |
| Requests outside the scope | 0 |
| Tokens | 0 in, 0 out |
| Time | 151.7 minutes |

**What this shows:** what the fixed code rules add to checks that code can do alone. "Right" means that the linked line is at most 3 lines from code that the planted problem changed.

**What it doesn't show:** what an AI does with the code. That needs access to the AI provider. It also doesn't show how well this works on a real product. The rules were written with these apps in view, and all of them are Python with FastAPI. Expect fewer places and more wrong leads elsewhere.
