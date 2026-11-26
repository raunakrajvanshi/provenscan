# Tasks: Safety gateway

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Separate the networks
  - [x] 1.1 Create the agent, target and model-egress networks
    - _Requirements: 1.5_
  - [x] 1.2 Prove from inside the agent container that direct access fails
    - _Requirements: 1.5_

- [x] 2. Build the rule engine
  - [x] 2.1 Add consent and exact scope checks
    - _Requirements: 1.1, 1.2_
  - [x] 2.2 Pin resolved addresses and re-check redirects
    - _Requirements: 1.3, 1.4_
  - [x] 2.3 Add rate, size, time and delay-test limits
    - _Requirements: 2.1, 2.3_
  - [x] 2.4 Pause on target distress
    - _Requirements: 2.2_

- [ ] 3. Add human control
  - [x] 3.1 Hold risky requests and accept single-use approvals
    - _Requirements: 3.1, 3.3_
  - [x] 3.2 Reject on timeout
    - _Requirements: 3.2_
  - [ ] 3.3 Add the stop command and fail-closed behaviour
    - _Requirements: 4.1, 4.2_

- [ ] 4. Add the audit log
  - [ ] 4.1 Record every decision with redaction
    - _Requirements: 5.1, 5.2_
  - [ ] 4.2 Chain entries and add a verify command
    - _Requirements: 5.3_

- [ ] 5. Attack the gateway
  - [ ] 5.1 Write the bypass suite and fix every escape
    - _Requirements: 1.1, 1.2, 1.3, 1.4_
  - [ ]* 5.2 Add property tests with generated URLs
    - _Requirements: 1.1, 1.2_
