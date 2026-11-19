# Tasks: Consent and options

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Model the record
  - [x] 1.1 Define the schema, required fields and option rules
    - _Requirements: 1.1, 1.2_
  - [ ] 1.2 Reject live targets and over-long permissions
    - _Requirements: 1.3, 1.4_

- [ ] 2. Build the state machine
  - [ ] 2.1 Implement approvals, including Option 2 and client approval
    - _Requirements: 2.1, 2.2, 2.3_
  - [ ] 2.2 Block one person from giving both approvals
    - _Requirements: 2.4_
  - [ ] 2.3 Implement expiry, withdrawal and return to draft
    - _Requirements: 3.1, 3.2, 3.3_

- [ ] 3. Make it auditable
  - [ ] 3.1 Add append-only history and the digest check
    - _Requirements: 4.1, 4.3_
  - [ ] 3.2 Expose `check` for other modules
    - _Requirements: 4.2_

- [ ] 4. Try it end to end
  - [ ] 4.1 Add command-line steps to create, approve and withdraw
    - _Requirements: 1.1, 2.1, 3.2_
  - [ ]* 4.2 Add property tests for random call sequences
    - _Requirements: 2.1, 3.1, 3.3_
