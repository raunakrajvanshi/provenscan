# Tasks: Agent core (LangChain)

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Build the plan
  - [x] 1.1 Create jobs and the coverage ledger
    - _Requirements: 1.1, 1.2, 1.4_
  - [x] 1.2 Add not-applicable evidence and reviewer decision
    - _Requirements: 1.3_

- [x] 2. Build shared tools
  - [x] 2.1 Write framework-neutral tools and data types
    - _Requirements: 2.1, 4.1_
  - [x] 2.2 Add account aliases and untrusted-text marking
    - _Requirements: 2.3, 2.4_
  - [x] 2.3 Add a test that lists tools and fails on extras
    - _Requirements: 2.2_

- [x] 3. Build the LangChain runner
  - [x] 3.1 Implement `AgentRunner` with `create_agent`
    - _Requirements: 4.2_
  - [x] 3.2 Add limits and keep evidence when they are reached
    - _Requirements: 3.1, 3.4_
  - [x] 3.3 Add checkpoints, resume and refusal handling
    - _Requirements: 3.2, 3.3_

- [x] 4. Add traces
  - [x] 4.1 Record steps, tokens and time under a run ID
    - _Requirements: 5.1_
  - [x] 4.2 Redact secrets and test with planted ones
    - _Requirements: 5.2_

- [ ] 5. Test the whole loop
  - [x] 5.1 Run with the fake model for every final status
    - _Requirements: 1.2, 3.4_
  - [x] 5.2 Add the prompt-injection test
    - _Requirements: 2.4_
  - [ ] 5.3 Run one real job per area on a development app
    - _Requirements: 4.2_
    - The check is written (`uv run python deploy/checks/agent.py --real`). Waiting for the approvals of 04, 08 and 09, and for access to the AI provider (`provenscan agent ready` lists what is missing).
