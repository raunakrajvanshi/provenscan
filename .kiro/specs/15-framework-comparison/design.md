# Design: Framework comparison

## Overview
Only the agent loop changes. Tools, prompts, gateway, checks and evaluation come from `core/`.

## Architecture
```
                    ┌─ langchain_runner ──┐
RunJob ─> same core ├─ deepagents_runner ─┼─> same gateway ─> same evaluation
                    └─ claude_sdk_runner ─┘
```

## Components and interfaces
| Runner | Entry point | Controls that are set |
|---|---|---|
| LangChain | `create_agent` | Tool list and `Watch`, our middleware for limits and records |
| Deep Agents | `create_deep_agent` | A harness profile that leaves out its nine tools, its summaries, its to-do list and its general helper. No `subagents`, `permissions` that deny every path, and files in memory only |
| Claude Agent SDK | `ClaudeSDKClient` with `ClaudeAgentOptions` | `tools` and `setting_sources` empty, `allowed_tools`, `mcp_servers`, `strict_mcp_config`, `permission_mode="dontAsk"`, hooks, an environment and a home folder of its own |

- `core/session.py` has `check_tools`. A runner must call it with the tools that the AI is really offered, and no tool works before that.
- `runners/shared.py` has `FrameworkRunner`: model, effort, limits, versions, differences and gaps. A subclass only writes `drive`, the loop for one test.
- `evaluation/frameworks.py` runs the shared tests, gives the exam and decides. `provenscan evaluation frameworks` starts it.

**Changed while building:**
- `can_use_tool` isn't used. With `dontAsk`, Claude Code refuses anything that isn't on the list without a question, and a `PreToolUse` hook also waits until the reply is complete. Otherwise it would start a tool from a reply that is then cut off or refused.
- Our tools reach the Claude Agent SDK through a server of our own, not `create_sdk_mcp_server`. That one answers wrong arguments itself, so `core` wouldn't know of them.
- Limits are checked in a `PostToolBatch` hook. It works, but its documentation only covers TypeScript.
- `interrupt_on` isn't used. The gateway asks people about risky requests, in the same way for every runner.

## Data models
`ComparisonRow` holds the framework's name, its `RunnerInfo` (versions, model, prompt, limits, differences), the result of the shared tests, the `Evaluation` with metrics and spread, gaps, own tools, lines of code and notes. `Decision` holds the choice, those that were tied, and those left out with the reason.

## Correctness properties
- **P1:** The tools visible to the AI are the same set in all three runners. Validates: 2.2, 2.3
- **P2:** Changing the runner doesn't change the job list. Validates: 1.2

## Error handling
A framework that can't support a control is reported as a gap. The control isn't dropped to make it work.

## Testing strategy
One shared test suite for every runner covers tools, limits, resume, refusal, redaction and injection. The evaluation runs only after a runner passes it. The runners talk to a stand-in for the AI provider on this computer, so the tests see each request that a framework really sends.

## Limits
Without access to the AI provider, a script answers instead of the model. That shows safety, equal work and upkeep, but not which framework helps the model most. Until then the decision is provisional.

Framework versions change quickly, so the result applies only to the recorded versions.
