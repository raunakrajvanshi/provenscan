# Tasks: JWT checks

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Build the token tools
  - [ ] 1.1 Add the token store and references
    - _Requirements: 4.4, 2.2_
  - [ ] 1.2 Implement the forge for JWT-01 to JWT-03
    - _Requirements: 1.1, 1.2, 1.3_
  - [ ] 1.3 Implement header changes with the lab key host
    - _Requirements: 1.4_

- [ ] 2. Build the controls
  - [ ] 2.1 Check the original and randomly signed tokens first
    - _Requirements: 4.1, 4.3_
  - [ ] 2.2 Add the decision order
    - _Requirements: 4.2_

- [ ] 3. Add the checks
  - [ ] 3.1 Implement JWT-01, 02, 03 and 05
    - _Requirements: 1.1, 1.2, 1.3, 1.4_
  - [ ] 3.2 Implement JWT-04 with an approved word list and secret redaction
    - _Requirements: 2.1, 2.3_
  - [ ] 3.3 Implement JWT-06, 07 and 08, including the design-risk result
    - _Requirements: 3.1, 3.2_

- [ ] 4. Measure
  - [ ] 4.1 Confirm each planted verifier triggers only its own entry
    - _Requirements: 4.2_
  - [ ] 4.2 Run repaired apps and scan all output for tokens
    - _Requirements: 4.4, 2.3_
