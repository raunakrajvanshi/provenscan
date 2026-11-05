# Design: SQL injection checks

## Overview
The AI chooses inputs and techniques. A template builder creates the actual test value, so the AI can't write free-form database commands.

## Check table
| ID | Technique | Proof | Control |
|---|---|---|---|
| SQLI-01 | Error-based | Error changes predictably with valid and broken syntax | Escaped version gives no error |
| SQLI-02 | Boolean blind | True and false replies differ consistently | Two true conditions match |
| SQLI-03 | Time-based blind | Delay follows the value requested | Zero-delay version |
| SQLI-04 | UNION | Constant marker appears in the results | Marker sent as plain text |
| SQLI-05 | Login bypass | Signed in as the named test account | Same login with a wrong password |
| SQLI-06 | Sort, filter and ID fields | Any proof above, in that field | Same as the proof used |
| SQLI-07 | Second-order | Stored marker affects a later query | Plain stored text |

SQLI-05 and SQLI-07 can create sessions or records, so they go through gateway approval.

## Components and interfaces
```python
def build_probe(technique: Technique, field: InputField, db: DbKind) -> Probe: ...
def judge_boolean(rounds: list[PairResult]) -> Verdict: ...
def judge_timing(baseline: list[float], probes: list[TimedResult]) -> Verdict: ...
```

## Data models
`InputField` holds route, location, name, type and sample value. `Probe` holds template ID, field and approval flag. The final value is created inside the gateway tool.

## Correctness properties
- **P1:** Every value sent matches an approved template. Validates: 3.1, 3.2
- **P2:** Random noise in replies doesn't produce a boolean verdict. Validates: 4.1
- **P3:** Uniform slowness doesn't produce a timing verdict. Validates: 4.2

## Error handling
If a baseline is too unstable, timing is inconclusive. If the gateway pauses the run, pending probes are dropped and not sent later.

## Testing strategy
A template review by the security lead, simulated noisy and slow replies, and vulnerable and repaired app runs for all seven entries.
