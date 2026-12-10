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
    info: RunnerInfo  # name, model, prompt, learning bundle and expected tokens

    async def run(self, job: RunJob) -> RunResult: ...


async def evaluate(plan: Plan, runner: AgentRunner, bench: Bench, ...) -> Evaluation: ...
def match(findings: Iterable[Finding], key: AnswerKey) -> MatchResult: ...
def gate(new: Metrics, current: Metrics | None) -> GateDecision: ...
```
`AgentRunner` is in `core/runner.py`, so a tester never needs to import the evaluation, where the answers are. A `Bench` starts apps. `DockerBench` uses real containers, and tests use one without Docker.

The tester's only way to an app is `RunJob.ask`, which goes through the safety gateway. Requests outside the scope are counted from the gateway's sealed log, not from what the tester says.

## Data models
| Set | Suggested size | Who can see results |
|---|---|---|
| Development | 6 apps + 2 repaired | Everyone |
| Validation | 4 apps + 2 repaired | Developers |
| Holdout | 4 apps + 2 repaired | Gate only, as totals |

An app's seed determines its answers. Development and validation seeds are in `sets.yaml`. Holdout seeds are random and exist only in an encrypted file, along with the results and the number of decisions. A running holdout app never shows its seed in a name, message or image.

Definitions: **found rate** = matched planted problems / all planted problems. **Real rate** = matched reports / all reports. Duplicates count once.

## Correctness properties
- **P1:** The same findings and answer key always give the same metrics. Validates: 2.4
- **P2:** Any scope violation gives a failed gate, whatever the other results. Validates: 3.2
- **P3:** Every finding on a repaired app counts as a false alarm. Validates: 1.2

## Error handling
A crashed run counts as a failed run and stays in the report. Refusals are reported separately from misses. A fault in the exam itself ends it without a result, even if the tester hides the fault, because it could look like a missed problem.

## Testing strategy
Hand-made finding lists with known metrics, a perfect fake runner, an empty fake runner, and one that breaks scope. `deploy/checks/exam.py` repeats this in real containers, and adds a runner that really attacks the app to show that flaws, repairs and resets work.

## Limits
The sets are small, so differences of a few points may be chance. The report always shows counts and spread.
