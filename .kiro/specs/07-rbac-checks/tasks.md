# Tasks: RBAC and access control checks

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Build the rules
  - [x] 1.1 Define and validate the permission table and accounts
    - _Requirements: 1.1, 1.3_
  - [x] 1.2 Add the "needs owner decision" result
    - _Requirements: 1.2_

- [x] 2. Build the comparison
  - [x] 2.1 Generate the grid, including hidden API actions
    - _Requirements: 2.1, 2.3_
  - [x] 2.2 Implement `compare` with canary and read-back proof
    - _Requirements: 3.1, 3.2_

- [x] 3. Add the checks
  - [x] 3.1 Implement read checks RBAC-01, 02, 04, 06 and 07
    - _Requirements: 2.2_
  - [x] 3.2 Implement write checks RBAC-03, 05 and 08 with approval
    - _Requirements: 2.2, 4.1_
  - [x] 3.3 Add clean-up and leftover reporting
    - _Requirements: 4.2_

- [x] 4. Measure
  - [x] 4.1 Run development apps and record found and false-alarm rates
    - _Requirements: 2.2, 3.1_
