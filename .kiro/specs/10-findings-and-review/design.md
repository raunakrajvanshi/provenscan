# Design: Findings and review

## Overview
A replay engine and a small review queue. A proof is stored as a recipe of steps, so it can be repeated exactly without asking the AI.

## Architecture
```
candidate ─replay─> proven ─review─> confirmed ─retest─> fixed
     └─> unproven        └─> rejected       ^────reopened───┘
```

## Components and interfaces
```python
class ProofRecipe(BaseModel):
    entry_id: str
    setup: list[Step]
    proof: list[Step]
    control: list[Step]
    expect: Expectation


def replay(recipe: ProofRecipe, consent_id: str) -> ReplayResult: ...
def review(finding_id: str, decision: Decision, by: str, reason: str | None) -> Finding: ...
```

## Data models
`Finding` holds ID, entry, root cause, endpoints, severity, state, evidence, recipe and review history. Root cause defaults to entry plus shared handler or route pattern. A reviewer can split or merge groups.

## Correctness properties
- **P1:** No finding becomes proven without two successful replays and a valid control. Validates: 1.2
- **P2:** No finding becomes confirmed without a named reviewer. Validates: 3.1
- **P3:** An offline app never makes a finding fixed. Validates: 4.2

## Error handling
Replays blocked by consent, limits or missing approval stay pending. They are never counted as unproven.

## Testing strategy
State tests, flaky-response simulations, and a retest against an app that is switched off, repaired or partly repaired.
