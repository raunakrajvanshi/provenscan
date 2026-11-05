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
| Runner | Entry point | Controls to set |
|---|---|---|
| LangChain | `create_agent` | Tool list and limit middleware |
| Deep Agents | `create_deep_agent` | `tools`, `permissions`, `subagents`, `backend`, `interrupt_on`. Limit or remove its default file and sub-agent tools |
| Claude Agent SDK | `ClaudeSDKClient` with `ClaudeAgentOptions` | `tools`, `allowed_tools`, `mcp_servers`, `strict_mcp_config`, `setting_sources`, `max_turns`, `can_use_tool` and hooks |

Core tools reach the Claude Agent SDK through `create_sdk_mcp_server`. Set `setting_sources` to an empty list so that a developer's own Claude settings, plugins and connectors don't affect results.

## Data models
`ComparisonRow` holds the framework, versions, metrics, spread, setting differences and notes.

## Correctness properties
- **P1:** The tools visible to the AI are the same set in all three runners. Validates: 2.2, 2.3
- **P2:** Changing the runner doesn't change the job list. Validates: 1.2

## Error handling
A framework that can't support a control is reported as a gap. The control isn't dropped to make it work.

## Testing strategy
One shared test suite for every runner covers tools, limits, resume, refusal, redaction and injection. The evaluation runs only after a runner passes it.

## Limits
Framework versions change quickly, so the result applies only to the recorded versions.
