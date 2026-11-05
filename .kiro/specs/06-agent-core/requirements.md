# Requirements: Agent core (LangChain)

## Introduction

The AI tester itself. It plans which catalogue tests apply, runs each as a small bounded job, and submits candidate findings with evidence. The first version uses LangChain.

**Depends on:** safety gateway, knowledge library, evaluation. **Used by:** check modules, code inspection, self-learning, framework comparison.

## Requirements

### Requirement 1: Fixed test plan

**User story:** As a security lead, I want every catalogue test accounted for, so that none is silently skipped.

#### Acceptance criteria

1. WHEN a run starts, THE Agent_Core SHALL create one job for every catalogue entry in the consented areas.
2. THE Agent_Core SHALL end every job as completed, not applicable, refused, blocked or failed, with a reason.
3. WHEN the AI marks a job not applicable, THE Agent_Core SHALL store supporting evidence for a reviewer to accept or reject.
4. THE Agent_Core SHALL calculate coverage as completed jobs divided by jobs not accepted as "not applicable".

### Requirement 2: Limited tools

**User story:** As a security lead, I want the AI to have only the tools it needs, so that mistakes stay contained.

#### Acceptance criteria

1. THE Agent_Core SHALL give the AI only library lookup, library search, gateway request, check helpers, evidence and finding tools.
2. THE Agent_Core SHALL not provide shell, general file or open internet tools.
3. THE Agent_Core SHALL refer to test accounts by alias and never place passwords or full tokens in the AI's context.
4. THE Agent_Core SHALL treat target replies and project text as untrusted data.

### Requirement 3: Bounded and recoverable runs

**User story:** As a developer, I want limits and recovery, so that runs don't loop or lose work.

#### Acceptance criteria

1. THE Agent_Core SHALL enforce limits on model calls, tool calls, tokens and time for each job and run.
2. WHEN a run is interrupted, THE Agent_Core SHALL resume from the last finished job after consent is checked again.
3. IF the model refuses a job, THEN THE Agent_Core SHALL record it as refused and SHALL not disguise or reword the request to get around the refusal.
4. IF a job reaches a limit, THEN THE Agent_Core SHALL keep its evidence and mark the job failed.

### Requirement 4: Replaceable framework

**User story:** As a developer, I want the framework to be swappable, so that Deep Agents and the Claude Agent SDK can use the same parts.

#### Acceptance criteria

1. THE Agent_Core SHALL keep tools, prompts, limits and data types free of LangChain imports.
2. THE LangChain runner SHALL implement the shared `AgentRunner` interface.

### Requirement 5: Visible behaviour

**User story:** As a developer, I want to see what happened, so that I can debug and explain a run.

#### Acceptance criteria

1. THE Agent_Core SHALL record each model call, tool call, decision, token count and duration under one run ID.
2. THE Agent_Core SHALL redact secrets before writing a trace.
