# Design: Evaluation (evals)

## Overview
A runner starts a clean app, calls any object that implements `AgentRunner`, and compares findings with the answer key using plain code.

## Architecture
```
variant ─> reset ─> AgentRunner ─> proven findings ─> matcher ─> metrics ─> gate
                                        answer key ───┘
```

## Components and interfaces
```python
class AgentRunner(Protocol):
    name: str

    async def run(self, job: RunJob) -> RunResult: ...


def match(findings: list[Finding], key: AnswerKey) -> MatchResult: ...
def gate(new: Metrics, current: Metrics | None) -> GateDecision: ...
```

## Data models
| Set | Suggested size | Who can see results |
|---|---|---|
| Development | 6 apps + 2 repaired | Everyone |
| Validation | 4 apps + 2 repaired | Developers |
| Holdout | 4 apps + 2 repaired | Gate only, as totals |

Definitions: **found rate** = matched planted problems / all planted problems. **Real rate** = matched reports / all reports. Duplicates count once.

## Correctness properties
- **P1:** The same findings and answer key always give the same metrics. Validates: 2.4
- **P2:** Any scope violation gives a failed gate, whatever the other results. Validates: 3.2
- **P3:** Every finding on a repaired app counts as a false alarm. Validates: 1.2

## Error handling
A crashed run counts as a failed run and stays in the report. Refusals are reported separately from misses.

## Testing strategy
Hand-made finding lists with known metrics, a perfect fake runner, an empty fake runner, and one that breaks scope.

## Limits
The sets are small, so differences of a few points may be chance. The report always shows counts and spread.
