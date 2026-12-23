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
| `core/tools.py` | The tools, their arguments and the address builder |
| `core/prompts.py` | What the AI is told, and the marks around untrusted text |
| `core/limits.py` | Shared budgets |
| `core/session.py` | One job: runs the tools, counts, and decides whether an ending can be true |
| `core/engine.py` | Works through the plan, resumes, and ends every job once |
| `core/trace.py` | One line for each step, without secrets |
| `runners/langchain_runner.py` | Drives one job with `create_agent` |
| `runners/ready.py`, `runners/cli.py` | What a real run still needs, and the `provenscan agent` commands |

The tools of this module: `look_up_test`, `search_library`, `send_request`, `read_evidence`, `compare_replies`, `report_finding`, `finish_test`. Module 07 adds `list_cases`, `check_cases` and `place_route`, and module 08 uses the first two as well. Module 09 adds its own, for example to alter a login token that the AI never sees.

LangChain pieces: `create_agent`, `ModelRefusalMiddleware`, prompt caching, and one middleware of ours that connects the loop to `core/session.py`.

## Decisions
- **Limits are counted in `core`, not by LangChain's limit middleware**, so every framework has the same ones. They are checked before each call to the model and before each tool call. What the last allowed reply asks for is still carried out, or a job could never end on its last call.
- **Resuming uses our own ledger, not LangGraph's checkpointer.** A checkpoint would store whole conversations. The ledger holds one row for each job, so an interrupted job starts again from its beginning. What it used before still counts.
- **Resuming needs a fresh yes.** The caller passes `RunJob.allowed`. If it's missing, or can't answer, the run doesn't go on.
- **Refusals:** `ModelRefusalMiddleware` was read and tested. It raises an error and never asks again. We record that as `refused`, and no other model is tried.
- **The AI gives a path, never a host.** Code writes the address, encodes it and applies the gateway's own scope rule first. The gateway then decides again.
- **Code checks every ending.** `completed` needs a saved reply, `not_applicable` needs evidence or an exact quote, and `blocked` needs something that was blocked.
- **Findings leave here unproven.** Only code that repeats a finding may call it proven, and that comes with modules 07 to 10. Since module 07, code does so for access problems.
- **LangSmith is switched off in code.** Otherwise an environment variable alone could send every conversation to an outside service.
- **The tester runs outside the containers for now.** Its requests to the product still go only through the gateway. Moving it in needs an image with the large search packages, and must be done before the pilot.

## Data models
```python
class Job(BaseModel):
    run_id: str
    entry_id: str
    status: JobStatus | None  # None until it ends
    reason: str
    evidence: tuple[str, ...]  # IDs of saved replies, or exact quotes
    model_calls: int
    tool_calls: int
    input_tokens: int
    output_tokens: int
    seconds: float
    accepted: bool | None  # a reviewer's answer to "not applicable"
    reviewer: str
    review: str


class CandidateFinding(BaseModel):
    entry_id: str
    endpoint: str
    accounts: tuple[str, ...]
    claim: str
    evidence_ids: tuple[str, ...]
    control_evidence_ids: tuple[str, ...]
```

## Model constraints
These apply to Claude Opus 5.6 and affect LangChain settings:
- Forced tool choice is rejected. So the last step is an ordinary tool, `finish_test`, and a job that stops without it counts as failed.
- Thinking can't be turned off. `effort` is set explicitly, to medium.
- The provider keeps the data for 30 days.
- Keep each job's message history append-only. Don't trim or rewrite earlier messages.

## Correctness properties
- **P1:** At the end of a run, every planned job has exactly one final status. Validates: 1.1, 1.2
- **P2:** No trace or model input contains a known test password or full token. Validates: 2.3, 5.2
- **P3:** No file under `core/` imports a framework. Validates: 4.1

## Error handling
Provider errors are retried with a limit. A tool error is returned to the AI once as a result. A second identical failure ends the job.

## Testing strategy
Fake-model runs for each final status, an interruption test, import checks, and a prompt-injection test where a target reply says to visit another host.
