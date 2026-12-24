# Design: Security score

## Overview
A pure function: `score(findings, coverage, rules) -> ScoreResult`. It has no database, network or clock access. A small service collects its input and keeps every result.

```
findings (10) ─┐
run's plan (06) ├─> ScoreService ─> score() ─> ScoreResult ─> sealed history ─> reports (12)
permission (02) ┘                     ^
                          rules.yaml ─┘
```

## Calculation
```
area     = max(0, weight - sum(deductions in that area))
raw      = round(100 * sum(area) / sum(weights of areas that apply))
total    = min(raw, 39 if any critical, else 69 if any high, else 100)
```
Everything is whole numbers, and halves are rounded up, so no computer gets another result.

## Worked examples
These match the examples on the plan page.

| Open findings | Areas (40/30/30) | Raw | Total |
|---|---|---|---|
| RBAC critical and high, SQLi critical, JWT medium | 3 / 5 / 24 | 32 | **32** |
| RBAC high, SQLi critical, JWT medium | 28 / 5 / 24 | 57 | **39** |
| RBAC high, JWT medium | 28 / 30 / 24 | 82 | **69** |
| JWT medium | 40 / 30 / 24 | 94 | **94** |
| None | 40 / 30 / 30 | 100 | **100** |

## Components and interfaces
```python
def score(findings: Iterable[ScoredFinding], coverage: Coverage, rules: Rules) -> ScoreResult: ...


class ScoreService:
    def make(self, project: str, run_id: str, option: Option, leads=()) -> SavedScore: ...
    def history(self, project: str) -> list[SavedScore]: ...
```

## Data models
| Type | Holds |
|---|---|
| `Rules` | A versioned YAML file with weights, deductions, limits, labels and the coverage threshold |
| `ScoredFinding` | ID, test, severity, state, number of endpoints, and whether it's a code-only lead |
| `Coverage` | How each of the 23 tests ended, the option, and what still waits for a person or a replay |
| `ScoreResult` | `status`, `total`, `label`, `areas`, `deductions`, `raw`, `limit`, `completed`, `counted`, `missing`, `option`, `leads`, `waiting` and `rules_version` |
| `SavedScore` | The result with its project, run, time and the fingerprint of the rules |

## Rules and their versions
The rules can't be loaded if a worse problem would cost less, or if a limit or label is out of order, because P2 would break. They are approved like a test: `provenscan library approve SCORE-RULES`. Any change cancels the approval, and **without an approval every score is a draft.**

Saved scores are never calculated again. They keep their points, their limit and their rules version. If someone changes the rules but not the version number, nothing more is saved until the number goes up.

## Which findings count
A draft score uses proven findings that haven't been rejected. A final score uses confirmed findings that aren't fixed. Unproven, rejected and code-only items never count. While there is anything left to review or repeat, the score is a draft, and so is one with claims in the run that nobody has taken in yet.

## Coverage
- **All 23 tests are expected.** A test that isn't in the plan, because the owner didn't agree to that area, is missing. A run of one area therefore gets no score, because 100 for a third of the tests would mislead.
- **An area needs at least one completed test.** Otherwise it would keep all its points without having been looked at, even at 80% overall.
- **"Not applicable" counts as missing until a person accepts it.** An area is left out only if that has happened for all its tests.
- An incomplete result has no total, label or area points. It still lists the open problems.

## Correctness properties
- **P1:** The order of findings never changes the result. Validates: 1.3
- **P2:** Adding a finding never raises the score, and fixing one never lowers it. Validates: 1.2, 2.1, 2.2
- **P3:** Every total is between 0 and 100, and never above the active limit. Validates: 2.1, 2.2
- **P4:** Coverage under 80% never produces a number. Validates: 3.1

## Error handling
Unknown severities or areas raise an error, and so does an open finding in an area that was accepted as not applicable, because one of the two must be wrong. If no area applies, the status is `incomplete`.

## Testing strategy
The worked examples, boundary tests at 39, 40, 69, 70, 79.9% and 80%, and property tests for P1 to P4.

## Decision for the security team
Weights, deductions and limits are proposals. Approve them before the pilot, because changing them later makes scores harder to compare.
