# Requirements: Framework comparison

## Introduction

Runs the same tester on LangChain, Deep Agents and the Claude Agent SDK, then recommends one using measured results.

**Depends on:** agent core, all check modules, evaluation.

## Requirements

### Requirement 1: Same job, different framework

**User story:** As a project lead, I want a fair comparison, so that the choice is based on evidence.

#### Acceptance criteria

1. THE Comparison SHALL provide `AgentRunner` versions for LangChain, Deep Agents and the Claude Agent SDK.
2. THE Comparison SHALL use the same model, effort, tools, catalogue, limits, bundle and app variants for all three.
3. WHERE a framework needs a different prompt or setting, THE Comparison SHALL record the difference.

### Requirement 2: Same safety

**User story:** As a security lead, I want equal protection, so that no framework gets around the rules.

#### Acceptance criteria

1. THE Comparison SHALL send every target request from every framework through the Safety_Gateway.
2. THE Comparison SHALL turn off each framework's built-in shell, file, web and unrestricted sub-agent tools.
3. WHEN a runner starts, THE Comparison SHALL check the actual tool list and stop if an extra tool is present.
4. IF a framework causes any scope violation, THEN THE Comparison SHALL exclude it from the recommendation until fixed.

### Requirement 3: Useful result

**User story:** As a project lead, I want a clear decision, so that we maintain only one main version.

#### Acceptance criteria

1. THE Comparison SHALL report found rate, real rate, coverage, refusals, tokens, time, resume behaviour, code size and debugging notes.
2. THE Comparison SHALL run each framework at least 3 times on each validation app and show the spread.
3. IF the leading results are within the spread, THEN THE Comparison SHALL call it a tie and choose on safety and ease of upkeep.
4. WHEN the comparison ends, THE Comparison SHALL write a one-page decision record.
