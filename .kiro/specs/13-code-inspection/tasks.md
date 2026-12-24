# Tasks: Code inspection (Option 2)

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [x] 1. Control access
  - [x] 1.1 Check Option 2 approval and make tools unavailable otherwise
    - _Requirements: 1.1, 1.3_
  - [x] 1.2 Create a scoped, read-only copy and block path escapes
    - _Requirements: 1.2, 3.1_
  - [x] 1.3 Delete the copy at the end or on withdrawal
    - _Requirements: 3.4_

- [x] 2. Protect secrets
  - [x] 2.1 Leave out risky files and history
    - _Requirements: 2.4_
  - [x] 2.2 Add scanning, replacement, stop-on-failure and owner notice
    - _Requirements: 2.1, 2.2, 2.3_
  - [x] 2.3 Test with planted secrets
    - _Requirements: 5.2_

- [x] 3. Find leads
  - [x] 3.1 Write Semgrep rules for the three areas
    - _Requirements: 4.1_
  - [x] 3.2 Add AI read tools with untrusted-text marking
    - _Requirements: 3.1, 3.3_
  - [x] 3.3 Confirm by test that project code is never run
    - _Requirements: 3.2_
  - [x] 3.4 Produce leads with location and suggested test
    - _Requirements: 4.2_

- [x] 4. Connect to live testing
  - [x] 4.1 Send leads to the check modules and link confirmed ones
    - _Requirements: 4.3_
  - [x] 4.2 Mark the rest "needs review"
    - _Requirements: 4.4_

- [ ] 5. Measure
  - [ ] 5.1 Compare Options 1 and 2 on the same apps
    - _Requirements: 5.1_
