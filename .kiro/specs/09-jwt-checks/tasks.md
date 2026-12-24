# Tasks: JWT checks

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Build the token tools
  - [x] 1.1 Add the token store and references
    - _Requirements: 4.4, 2.2_
  - [x] 1.2 Implement the forge for JWT-01 to JWT-03
    - _Requirements: 1.1, 1.2, 1.3_
  - [x] 1.3 Implement header changes with the lab key host
    - _Requirements: 1.4_

- [x] 2. Build the controls
  - [x] 2.1 Check the original and randomly signed tokens first
    - _Requirements: 4.1, 4.3_
  - [x] 2.2 Add the decision order
    - _Requirements: 4.2_

- [ ] 3. Add the checks
  - [x] 3.1 Implement JWT-01, 02, 03 and 05
    - _Requirements: 1.1, 1.2, 1.3, 1.4_
  - [ ] 3.2 Implement JWT-04 with an approved word list and secret redaction
    - _Requirements: 2.1, 2.3_
    - Written and tested. Waiting for a security reviewer: `provenscan library show WEAK-SECRETS`, then `provenscan library approve WEAK-SECRETS --by "Name"`. Until then, JWT-04 doesn't run.
  - [x] 3.3 Implement JWT-06, 07 and 08, including the design-risk result
    - _Requirements: 3.1, 3.2_

- [x] 4. Measure
  - [x] 4.1 Confirm each planted verifier triggers only its own entry
    - _Requirements: 4.2_
  - [x] 4.2 Run repaired apps and scan all output for tokens
    - _Requirements: 4.4, 2.3_
