# Tasks: Evaluation (evals)

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Prepare the test sets
  - [ ] 1.1 Build development, validation and holdout variants with repaired apps
    - _Requirements: 1.1, 1.2_
  - [ ] 1.2 Lock down holdout access and count its uses
    - _Requirements: 1.3, 1.4_

- [ ] 2. Build scoring for the tester
  - [ ] 2.1 Implement matching by entry and endpoint
    - _Requirements: 2.4_
  - [ ] 2.2 Implement overall and per-area metrics with counts
    - _Requirements: 2.1, 2.2_

- [ ] 3. Build the runner
  - [ ] 3.1 Add `AgentRunner`, the fake model and three fake runners
    - _Requirements: 4.3_
  - [ ] 3.2 Add reset, version records and token confirmation
    - _Requirements: 4.1, 4.2_
  - [ ] 3.3 Add repeated runs and spread
    - _Requirements: 2.3_

- [ ] 4. Build the gate
  - [ ] 4.1 Implement thresholds, scope failure and regression rules
    - _Requirements: 3.1, 3.2, 3.3_
  - [ ] 4.2 Check the gate with the fake runners
    - _Requirements: 3.1, 3.2, 3.3_
