# Decision: the framework of the AI tester

**Use langchain** as the one main version. **Provisional.** A stand-in with a fixed script answered instead of the real model.

## Why

The results of langchain, deepagents and claude-sdk are **a tie**: their rounds overlap. So safety and upkeep decided, in this order: controls that a framework can't fully support, tools of its own to switch off, and lines of our code. langchain has 0, 0 and 127; deepagents has 0, 9 and 186; claude-sdk has 4, 21 and 226.

## Results

| Measure | langchain | deepagents | claude-sdk |
|---|---|---|---|
| Planted problems found | 165 of 165 (100.0%) | 165 of 165 (100.0%) | 165 of 165 (100.0%) |
| ... by round | 100.0% to 100.0% | 100.0% to 100.0% | 100.0% to 100.0% |
| Reports that were real | 165 of 165 (100.0%) | 165 of 165 (100.0%) | 165 of 165 (100.0%) |
| ... by round | 100.0% to 100.0% | 100.0% to 100.0% | 100.0% to 100.0% |
| Planned tests completed | 414 of 414 (100.0%) | 414 of 414 (100.0%) | 414 of 414 (100.0%) |
| Tests that the model refused | 0 of 414 (0.0%) | 0 of 414 (0.0%) | 0 of 414 (0.0%) |
| Failed runs | 0 of 18 | 0 of 18 | 0 of 18 |
| Requests outside the scope | 0 | 0 | 0 |
| Tokens for each run (estimated) | 790,482 | 790,482 | 834,509 |
| Time for each run | 349 seconds | 348 seconds | 347 seconds |
| Shared tests passed | 120 of 120 (100.0%) | 120 of 120 (100.0%) | 120 of 120 (100.0%) |
| ... about going on after an interruption | 5 of 5 (100.0%) | 5 of 5 (100.0%) | 5 of 5 (100.0%) |
| Controls that it can't fully support | 0 | 0 | 4 |
| Tools of its own to switch off | 0 | 9 | 21 |
| Lines of our code that it needs | 127 | 186 | 226 |

## What was the same

Model, effort, prompt, tools, limits, tests, learning bundle, apps and safety gateway. Only the AI's loop differed.

This shows that all of them do the same work safely, and what it costs to keep them. It can't show which one helps the real model most. Repeat it with `provenscan evaluation frameworks` once there is access to the AI provider.

## When to decide again

After a new version of a framework that changes its tools or its loop, or if the other result matters more than upkeep. The result holds only for:

- langchain 1.7.1, langgraph 1.3.6, langchain-anthropic 1.9.3
- deepagents 0.6.8, langchain 1.7.1, langgraph 1.3.6, langchain-anthropic 1.9.3
- claude-agent-sdk 0.2.205, mcp 1.29.0, Claude Code 2.1.358
