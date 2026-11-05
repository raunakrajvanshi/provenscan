# Tasks: Security score

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Define the rules
  - [ ] 1.1 Create the versioned rules file and result types
    - _Requirements: 1.1, 4.1_
  - [ ] 1.2 Review the rules with the security lead
    - _Requirements: 1.1, 1.2, 2.1, 2.2_

- [ ] 2. Implement the calculation
  - [ ] 2.1 Add area points, deductions and grouped findings
    - _Requirements: 1.2, 1.4_
  - [ ] 2.2 Add limits and labels
    - _Requirements: 2.1, 2.2, 2.3_
  - [ ] 2.3 Add coverage, area scaling and draft status
    - _Requirements: 3.1, 3.2, 3.3_
  - [ ] 2.4 List code-only leads and keep rule versions
    - _Requirements: 4.2, 4.3_

- [ ] 3. Prove it
  - [ ] 3.1 Add worked examples and boundary tests
    - _Requirements: 1.2, 2.1, 2.2, 3.1_
  - [ ] 3.2 Add property tests and a no-model import check
    - _Requirements: 1.3_
