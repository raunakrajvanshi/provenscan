# Tasks: Findings and review

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Build replay
  - [ ] 1.1 Define proof recipes and have each check module produce them
    - _Requirements: 1.1_
  - [ ] 1.2 Implement double replay with control and unproven reasons
    - _Requirements: 1.1, 1.2, 1.3_

- [ ] 2. Build the finding record
  - [ ] 2.1 Add states, redacted evidence and starting severity
    - _Requirements: 2.2, 2.3_
  - [ ] 2.2 Group by root cause
    - _Requirements: 2.1_

- [ ] 3. Build the review queue
  - [ ] 3.1 Add confirm, reject and severity change with reasons
    - _Requirements: 3.1_
  - [ ] 3.2 Add not-applicable decisions and draft status
    - _Requirements: 3.2, 3.3_

- [ ] 4. Build retest
  - [ ] 4.1 Repeat saved proofs after a consent check
    - _Requirements: 4.1_
  - [ ] 4.2 Add fixed and reopened rules, including the offline-app case
    - _Requirements: 4.2, 4.3_
