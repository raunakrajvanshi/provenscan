# Design: Agent core (LangChain)

## Overview
Code owns the plan and the coverage list. The AI works on one catalogue entry at a time, with a fresh context and a small budget.

## Architecture
```
consent -> planner -> 23 jobs -> [agent loop per job] -> candidate findings -> verification
                        │              ├ library.get / search
                        └ coverage     ├ check helpers
                          ledger       └ gateway.request
```

## Components and interfaces
| Component | Responsibility |
|---|---|
| `core/planner.py` | Creates jobs and the coverage ledger. No AI |
| `core/tools.py` | Framework-neutral tool functions |
| `core/limits.py` | Shared budgets |
| `runners/langchain_runner.py` | Wraps the above with `create_agent` |

LangChain pieces: `create_agent`, `ModelCallLimitMiddleware`, `ToolCallLimitMiddleware`, `ModelRefusalMiddleware`, and a checkpointer for resuming. Confirm how `ModelRefusalMiddleware` behaves before using it: requirement 3.3 needs refusals recorded, not retried elsewhere.

## Data models
```python
class Job(BaseModel):
    run_id: str
    entry_id: str
    status: JobStatus
    reason: str | None
    evidence_ids: list[str]
    tokens: int
    seconds: float


class CandidateFinding(BaseModel):
    entry_id: str
    endpoint: str
    accounts: list[str]
    claim: str
    evidence_ids: list[str]
    control_evidence_ids: list[str]
```

## Model constraints
These apply to Claude Opus 5.6 and affect LangChain settings:
- Forced tool choice is rejected. LangChain's `with_structured_output` uses a forced tool call by default, so set `method="json_schema"`.
- Thinking can't be turned off. Set `effort` explicitly.
- Keep each job's message history append-only. Don't trim or rewrite earlier messages.

## Correctness properties
- **P1:** At the end of a run, every planned job has exactly one final status. Validates: 1.1, 1.2
- **P2:** No trace or model input contains a known test password or full token. Validates: 2.3, 5.2
- **P3:** No file under `core/` imports a framework. Validates: 4.1

## Error handling
Provider errors are retried with a limit. A tool error is returned to the AI once as a result. A second identical failure ends the job.

## Testing strategy
Fake-model runs for each final status, an interruption test, import checks, and a prompt-injection test where a target reply says to visit another host.
