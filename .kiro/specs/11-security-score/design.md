# Design: Security score

## Overview
A pure function: `score(findings, coverage, rules) -> ScoreResult`. It has no database, network or clock access.

## Calculation
```
area     = max(0, weight - sum(deductions in that area))
raw      = round(100 * sum(area) / sum(weights of areas that apply))
total    = min(raw, 39 if any critical, else 69 if any high, else 100)
```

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
def score(findings: list[ScoredFinding], coverage: Coverage, rules: Rules) -> ScoreResult: ...
```

## Data models
`Rules` is a versioned YAML file holding weights, deductions, limits, labels and the coverage threshold. `ScoreResult` holds `status`, `total`, `label`, `areas`, `deductions`, `limit`, `coverage`, `option` and `rules_version`.

## Which findings count
A draft score uses proven findings that haven't been rejected. A final score uses confirmed findings that aren't fixed. Unproven, rejected and code-only items never count.

## Correctness properties
- **P1:** The order of findings never changes the result. Validates: 1.3
- **P2:** Adding a finding never raises the score, and fixing one never lowers it. Validates: 1.2, 2.1, 2.2
- **P3:** Every total is between 0 and 100, and never above the active limit. Validates: 2.1, 2.2
- **P4:** Coverage under 80% never produces a number. Validates: 3.1

## Error handling
Unknown severities or areas raise an error. If no area applies, the status is `incomplete`.

## Testing strategy
The worked examples, boundary tests at 39, 40, 69, 70, 79.9% and 80%, and property tests for P1 to P4.

## Decision for the security team
Weights, deductions and limits are proposals. Approve them before the pilot, because changing them later makes scores harder to compare.
