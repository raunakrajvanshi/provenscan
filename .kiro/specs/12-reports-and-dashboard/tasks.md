# Tasks: Reports and dashboard

Sub-tasks marked `*` are optional. Numbers after each sub-task point to acceptance criteria in `requirements.md`.

- [ ] 1. Build the shared data
  - [ ] 1.1 Create `ReportData` and `ProjectSummary`
    - _Requirements: 1.1, 3.1_

- [ ] 2. Build the reports
  - [ ] 2.1 Build the owner report with plain text and the score-limit note
    - _Requirements: 1.1, 1.2, 1.3_
  - [ ] 2.2 Build the technical appendix with all test statuses
    - _Requirements: 2.1, 2.3_
  - [ ] 2.3 Add file and line for Option 2
    - _Requirements: 2.2_

- [ ] 3. Build the dashboard
  - [ ] 3.1 Show scores, changes and states without ranking
    - _Requirements: 3.1, 3.2, 3.4_
  - [ ] 3.2 Mark results that can't be compared
    - _Requirements: 3.3_

- [ ] 4. Protect the data
  - [ ] 4.1 Add role checks and access tests
    - _Requirements: 4.1, 4.2_
  - [ ] 4.2 Add view logs and scheduled evidence deletion
    - _Requirements: 4.3, 4.4_

- [ ] 5. Test with a reader
  - [ ] 5.1 Ask a non-technical person to name the top fix and explain the score
    - _Requirements: 1.1, 1.2_
